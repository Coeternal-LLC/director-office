package rail

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type Resource struct {
	URL         string `json:"url"`
	Description string `json:"description"`
	MIME        string `json:"mimeType"`
}
type Requirement struct {
	Scheme  string            `json:"scheme"`
	Network string            `json:"network"`
	Asset   string            `json:"asset"`
	To      string            `json:"payTo"`
	Amount  string            `json:"amount"`
	Timeout int64             `json:"maxTimeoutSeconds"`
	Extra   map[string]string `json:"extra"`
}
type Challenge struct {
	Version    int            `json:"x402Version"`
	Resource   Resource       `json:"resource"`
	Accepts    []Requirement  `json:"accepts"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

func header(h http.Header, key string, out any) error {
	values := h.Values(key)
	if len(values) != 1 || len(values[0]) > 16384 {
		return e.Uncertain
	}
	b, err := base64.StdEncoding.Strict().DecodeString(values[0])
	if err != nil {
		return e.Uncertain
	}
	if _, err = jcs.Decode(b); err != nil || json.Unmarshal(b, out) != nil {
		return e.Uncertain
	}
	return nil
}

// PaidJSON implements the exact EIP-3009 profile. No session, redirect,
// automatic payment retries, token allowance or alternate settlement method.
func PaidJSON(j e.Job, id string, c *http.Client, wallet *eth.Account, method string, resource Resource, payee string, units int64, role string, rpc RPC) (map[string]any, error) {
	if (method != "GET" || role != "x402") && (method != "POST" || role != "compute" || resource.URL != "https://api.venice.ai/api/v1/x402/top-up") {
		return nil, e.Denied
	}
	if resource.MIME != "application/json" || resource.Description == "" || units <= 0 || units > e.Max {
		return nil, e.Denied
	}
	request := func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(j.Context, method, resource.URL, nil)
		if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil || req.URL.Fragment != "" {
			return nil, e.Denied
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Idempotency-Key", id)
		return req, nil
	}
	first, err := request()
	if err != nil || j.Current(id) != nil {
		return nil, e.Denied
	}
	challenge, err := c.Do(first)
	if err != nil {
		return nil, e.Denied
	}
	challenge.Body.Close()
	var raw json.RawMessage
	var terms Challenge
	if challenge.StatusCode != 402 || len(challenge.Header.Values("Set-Cookie")) != 0 || header(challenge.Header, "PAYMENT-REQUIRED", &raw) != nil {
		return nil, e.Denied
	}
	// "extensions":{} is a well-formed way to explicitly request no extensions.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, e.Denied
	}
	if v, ok := fields["extensions"]; ok {
		x, _ := jcs.Canonicalize(v)
		if string(x) != "{}" {
			return nil, e.Denied
		}
		delete(fields, "extensions")
	}
	raw, err = json.Marshal(fields)
	if err != nil || e.Decode(raw, &terms) != nil || terms.Version != 2 || terms.Resource != resource || len(terms.Accepts) != 1 {
		return nil, e.Denied
	}
	option := terms.Accepts[0]
	extra := option.Extra
	if option.Network != Network || option.Scheme != "exact" || option.Asset != Token || option.To != payee ||
		option.Amount != strconv.FormatInt(units, 10) || option.Timeout < 1 || option.Timeout > e.Max ||
		extra["name"] != "USD Coin" || extra["version"] != "2" || !(len(extra) == 2 || (len(extra) == 3 && extra["assetTransferMethod"] == "eip3009")) {
		return nil, e.Denied
	}
	at := j.Clock().Unix()
	deadline := at + min(option.Timeout, 300)
	for _, p := range j.Proofs {
		deadline = min(deadline, p.Until)
	}
	if j.Current(id) != nil {
		return nil, e.Denied
	}
	a, err := Authorization(wallet, payee, units, at, deadline, Nonce(j, role, wallet.Hex()))
	if err != nil || (role == "compute" && rpc.Funded(j.Context, a) != nil) {
		return nil, e.Denied
	}
	sig := append(append(a.R[:], a.S[:]...), a.V)
	data, err := jcs.Marshal(map[string]any{"x402Version": 2, "accepted": option, "resource": resource,
		"payload": map[string]any{"signature": eth.Hex(sig), "authorization": map[string]string{
			"from": wallet.Hex(), "to": payee, "value": option.Amount, "validAfter": a.ValidAfter.String(),
			"validBefore": a.ValidBefore.String(), "nonce": eth.Hex(a.Nonce[:])}}})
	if err != nil {
		return nil, e.Denied
	}
	defer clear(data)
	paid, err := request()
	if err != nil {
		return nil, e.Denied
	}
	paid.Header.Set("PAYMENT-SIGNATURE", base64.StdEncoding.EncodeToString(data))
	if j.Current(id) != nil || j.Clock().Unix() >= deadline {
		return nil, e.Denied
	}
	resp, err := c.Do(paid)
	if err != nil {
		return nil, e.Uncertain
	}
	var settlement struct {
		Success                             bool
		Network, Payer, Amount, Transaction string
	}
	var result map[string]any
	if Read(resp, &result) != nil || result == nil || header(resp.Header, "PAYMENT-RESPONSE", &settlement) != nil ||
		!settlement.Success || settlement.Network != Network || settlement.Payer != wallet.Hex() ||
		(settlement.Amount != "" && settlement.Amount != option.Amount) || !TxID(settlement.Transaction) || j.Current(id) != nil {
		return nil, e.Uncertain
	}
	return map[string]any{"status": "provider_reported", "transaction": settlement.Transaction, "data": result}, nil
}

func TxID(s string) bool { return len(s) == 66 && s[:2] == "0x" && e.Digest(s[2:]) }
