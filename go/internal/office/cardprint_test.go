package office

import (
	"errors"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

type fakePrinter struct {
	orders []string // external ids
	addrs  []printorder.Address
	fail   error
}

func (f *fakePrinter) Host() string { return "api.printify.com" }

func (f *fakePrinter) CreateOrder(ext, label string, a printorder.Address, product string, variant int64) (string, error) {
	if f.fail != nil {
		return "", f.fail
	}
	if product != "prod_print" || variant != 17 {
		return "", errors.New("wrong item")
	}
	f.orders, f.addrs = append(f.orders, ext), append(f.addrs, a)
	return "pf_" + ext[:8], nil
}

func shipped(fs *fakeStripe, sid string) {
	s := fs.sessions[sid]
	s.CollectedInformation = &struct {
		ShippingDetails *struct {
			Name    string          `json:"name"`
			Address *stripe.Address `json:"address"`
		} `json:"shipping_details"`
	}{ShippingDetails: &struct {
		Name    string          `json:"name"`
		Address *stripe.Address `json:"address"`
	}{Name: "Ada Lovelace Buyer", Address: &stripe.Address{Line1: "1 Main St", City: "Washington", State: "DC", PostalCode: "20001", Country: "US"}}}
}

func newPrintingCards(t *testing.T) (*Cards, *fakeStripe, *fakePrinter) {
	c, fs := newCards(t)
	fp := &fakePrinter{}
	c.Printer = fp
	fs.price.Metadata = map[string]string{PrintProductKey: "prod_print", PrintVariantKey: "17"}
	return c, fs, fp
}

func payOrder(t *testing.T, c *Cards, fs *fakeStripe) (string, string) {
	t.Helper()
	_, id, err := c.Checkout("price_shirt")
	if err != nil {
		t.Fatal(err)
	}
	sid := "cs_test_" + id
	fs.pay(sid)
	shipped(fs, sid)
	return id, sid
}

func TestCardPrintOrderOnce(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	id, sid := payOrder(t, c, fs)
	for i := 0; i < 3; i++ {
		if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := c.PrintPending(); n != 0 || err != nil {
		t.Fatalf("pending after printing: %d %v", n, err)
	}
	if len(fp.orders) != 1 || fp.orders[0] != strings.TrimPrefix(id, "co_") {
		t.Fatalf("printify orders %v", fp.orders)
	}
	if a := fp.addrs[0]; a.FirstName != "Ada Lovelace" || a.LastName != "Buyer" || a.Region != "DC" || a.Zip != "20001" {
		t.Fatalf("address %+v", a)
	}
	all := c.Office.Store.All()
	if len(all) != 5 || all[3]["action"] != CardPrintAction || all[4]["outcome"] != "success" || all[4]["reference"] != "pf_"+id[3:11] {
		t.Fatalf("entries %v", all[3:])
	}
	in := all[3]["input"].(map[string]any)
	if in["ship_to"].(map[string]any)["withheld"] != "private" {
		t.Fatalf("address not withheld: %v", in)
	}
	for i := 3; i < 5; i++ {
		if line := string(c.Office.Store.Lines(i, 1)[0]); strings.Contains(line, "1 Main St") || strings.Contains(line, "Lovelace") {
			t.Fatal("address or name in the public log")
		}
	}
	if v, _ := c.CardOrderView(id); v["print"].(map[string]any)["state"] != "placed" {
		t.Fatalf("view %v", v)
	}
}

func TestCardPrintNeedsMapping(t *testing.T) {
	c, fs, _ := newPrintingCards(t)
	fs.price.Metadata = nil
	var ce *CardError
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) || c.Office.Store.Len() != 0 {
		t.Fatalf("unmapped price sold while printing is on: %v", err)
	}
}

func TestCardPrintPendingAfterAStop(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	id, sid := payOrder(t, c, fs)
	printer := c.Printer
	c.Printer = nil // the office stops between recording the payment and printing
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	c.Printer = printer
	if n, err := c.PrintPending(); n != 1 || err != nil || len(fp.orders) != 1 {
		t.Fatalf("%d %v %v", n, err, fp.orders)
	}
	if n, _ := c.PrintPending(); n != 0 || len(fp.orders) != 1 {
		t.Fatal("printed twice")
	}
	if v, _ := c.CardOrderView(id); v["print"].(map[string]any)["state"] != "placed" {
		t.Fatalf("view %v", v)
	}
}

func TestCardPrintFailuresAreNotRetried(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	fp.fail = &printorder.Error{Status: 503, Message: "down"}
	id, sid := payOrder(t, c, fs)
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	if l := c.Office.Store.Last(); l["action"] != CardPrintAction || l["outcome"] != "unknown" {
		t.Fatalf("%v", l)
	}
	if c.Office.Store.All()[2]["action"] != CardPaidAction {
		t.Fatal("payment not recorded")
	}
	fp.fail = nil
	if n, _ := c.PrintPending(); n != 0 || len(fp.orders) != 0 {
		t.Fatal("an unknown print order was retried")
	}
	if v, _ := c.CardOrderView(id); v["state"] != "paid" || v["print"].(map[string]any)["state"] != "unknown" {
		t.Fatalf("view %v", v)
	}
}

func TestCardPrintWithoutAddress(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	_, id, _ := c.Checkout("price_shirt")
	fs.pay("cs_test_" + id) // no shipping details
	if err := c.HandleEvent(event("checkout.session.completed", "cs_test_"+id)); err != nil {
		t.Fatal(err)
	}
	if l := c.Office.Store.Last(); l["outcome"] != "failure" || len(fp.orders) != 0 {
		t.Fatalf("%v", l)
	}
}

func TestCardRecoveryNeedsOriginalCharge(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	c.Office.Signer = nil
	_, sid := payOrder(t, c, fs)
	printer := c.Printer
	c.Printer = nil
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	c.Printer = printer
	s := fs.sessions[sid]
	s.PaymentIntent = "pi_changed"
	if n, _ := c.PrintPending(); n != 0 || len(fp.orders) != 0 {
		t.Fatal("payment changed before resumed printing")
	}
	s.PaymentIntent = "pi_test_1"
	s.AmountTotal++
	if n, _ := c.PrintPending(); n != 0 || len(fp.orders) != 0 {
		t.Fatal("amount changed before resumed printing")
	}
	_, other := payOrder(t, c, fs)
	if err := c.HandleEvent(event("checkout.session.completed", other)); err != nil {
		t.Fatal(err)
	}
	if len(fp.orders) != 0 || c.Office.Store.Last()["outcome"] != "other" {
		t.Fatal("duplicate captured payment")
	}
}
