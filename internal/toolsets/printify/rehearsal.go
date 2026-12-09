package printify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	api "github.com/Coeternal-LLC/director-office/internal/printify"
)

// The staging client speaks the vendor's order protocol to this transport only.
// There is no socket, token lookup, upstream fallback, or configurable hostname.
type rehearsalTransport struct{}

func (rehearsalTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	const prefix = "/v1/shops/staging/orders/"
	if r.URL.Host != "printify.invalid" || !strings.HasPrefix(r.URL.Path, prefix) {
		return nil, fmt.Errorf("unexpected Printify rehearsal destination")
	}
	path := strings.TrimPrefix(r.URL.Path, prefix)
	var body any
	var status int
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(path, ".json"):
		id := strings.TrimSuffix(path, ".json")
		o, err := rehearsalOrder(id)
		if err != nil {
			return nil, err
		}
		body = map[string]any{"id": id, "status": o.status, "line_items": []any{map[string]any{"product_id": o.product, "variant_id": o.variant, "quantity": o.quantity, "cost": o.item}}, "total_shipping": o.shipping, "total_tax": o.tax, "currency": "USD"}
		status = http.StatusOK
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/send_to_production.json"):
		id := strings.TrimSuffix(path, "/send_to_production.json")
		if _, err := rehearsalOrder(id); err != nil {
			return nil, err
		}
		body = map[string]any{"id": id}
		status = http.StatusAccepted
	default:
		return nil, fmt.Errorf("unsupported Printify rehearsal request")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(b)))}, nil
}
func newRehearsalConfirmation() (*Confirmation, error) {
	c, err := api.New("https://printify.invalid", "simulation", "staging")
	if err != nil {
		return nil, err
	}
	c.HTTP = &http.Client{Transport: rehearsalTransport{}}
	return &Confirmation{scope: "staging-fixtures", lookup: (&Printify{client: c}).heldOrder, simulateRelease: c.SendToProduction}, nil
}
