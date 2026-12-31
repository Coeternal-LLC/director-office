package model

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// NewRestricted creates a fixed client for an approved route. Each attempt
// uses a fresh, direct HTTP/1 connection so that Go cannot transparently
// replay a completion on a reused connection or follow a provider redirect.
// The routing package separately checks eligibility and independent evidence.
func NewRestricted(ep Endpoint) (*Client, error) {
	u, err := url.Parse(ep.BaseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1")) {
		return nil, errors.New("invalid restricted model origin")
	}
	if ep.Model == "" || ep.APIKey == "" || ep.Params == nil {
		return nil, errors.New("incomplete restricted model configuration")
	}
	for _, key := range []string{"model", "messages"} {
		if _, found := ep.Params[key]; found {
			return nil, errors.New("reserved model parameter")
		}
	}
	// Detach nested provider settings from caller-controlled maps.
	params, err := jcs.Plain(ep.Params)
	if err != nil {
		return nil, err
	}
	ep.Params = params.(map[string]any)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	hc := &http.Client{
		Timeout: ep.Timeout,
		Transport: &http.Transport{
			Protocols: protocols, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c := NewEndpoint(ep, hc)
	c.restricted = true
	return c, nil
}

// A receipt reference is an opaque segment under the existing API base.
// It must never choose another resource for an authenticated request.
var receiptSegment = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,250}$`)
