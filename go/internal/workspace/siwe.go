package workspace

import (
	"fmt"
	"regexp"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
)

type identity struct {
	origin
	App     string `json:"app_id"`
	Compose string `json:"compose_hash"`
	Project string `json:"project"`
	Address string `json:"address"`
	Chain   int64  `json:"chain_id"`
	Nonce   string `json:"nonce,omitempty"`
}

var nonce = regexp.MustCompile("^[A-Za-z0-9]{8,128}$")

func walletPlan(j job, p action.Plan, w *broker) (action.Plan, execute, error) {
	var x identity
	if parse(j.Args, &x) != nil || !x.ok() || !label.MatchString(x.Project) || x.Chain < 1 || x.Chain >= 1<<53 || x.App == "" || x.Compose == "" || j.Credential != "" || j.Maximum != 0 {
		return p, nil, invalid
	}
	a, e := eth.ParseAddress(x.Address)
	if e != nil || eth.ChecksumAddress(a) != x.Address {
		return p, nil, invalid
	}
	p.Capability = "6.4"
	if j.Operation == "siwe-nonce" {
		if x.Nonce != "" {
			return p, nil, invalid
		}
		return p, func(s *session) (any, error) {
			v := siteHTTP{s, x.origin}
			r, e := v.exchange("GET", "/siwe/nonce", "", "", nil)
			n := r.object()
			if e != nil || r.status != 200 || len(r.headers.Values("Set-Cookie")) > 0 || len(n) != 1 || !nonce.MatchString(str(n["nonce"])) {
				return nil, uncertain
			}
			return n, nil
		}, nil
	}
	if !nonce.MatchString(x.Nonce) {
		return p, nil, invalid
	}
	// The nonce is reserved before signing. One origin gets one use irrespective
	// of changes to account, chain, lifetime, review or key.
	p.Key = fingerprint([]string{"siwe", x.Host, x.Nonce})
	domain := "coeternal/" + x.Project + "/Spirit/siwe/manager/sign-in-only/v1/" + fingerprint([]any{x.base(), j.Account, x.Chain})
	return p, func(s *session) (any, error) {
		s.minimum = openingWindow
		if w.info == nil || w.derive == nil || s.check() != nil {
			return nil, invalid
		}
		info, e := w.info()
		if e != nil || info["app_id"] != x.App || info["compose_hash"] != x.Compose {
			return nil, invalid
		}
		k, e := w.derive(domain, "secp256k1")
		if e != nil {
			return nil, invalid
		}
		defer clear(k)
		signer, e := eth.NewAccount(k)
		if e != nil || signer.Hex() != x.Address || s.check() != nil {
			return nil, invalid
		}
		now := time.Now().UTC().Truncate(time.Second)
		expires := min(now.Unix()+120, j.Expires, action.Expiry(s.ctx))
		wire := fmt.Sprintf("%s wants you to sign in with your Ethereum account:\n%s\n\nSign in to %s.\n\nURI: %s\nVersion: 1\nChain ID: %d\nNonce: %s\nIssued At: %s\nExpiration Time: %s\nRequest ID: %s", x.Host, x.Address, x.Host, x.base(), x.Chain, x.Nonce, now.Format(time.RFC3339), time.Unix(expires, 0).UTC().Format(time.RFC3339), s.id)
		v := siteHTTP{s, x.origin}
		r, e := v.exchange("POST", "/siwe/verify", "", "application/json", args(object{"message": wire, "signature": signer.PersonalSign([]byte(wire))}))
		if !s.dispatched {
			return nil, uncertain
		}
		s.minimum = openingWindow - requestTimeout
		c, until, err := cookie(r, "__Host-siwe")
		outstanding := object{"urgent": "sign-in termination unconfirmed", "id": s.id}
		if e != nil || r.status != 204 || err != nil {
			return outstanding, uncertain
		}
		// Always attempt the approved logout, even on an inconsistent session.
		r, e = v.exchange("GET", "/siwe/session", c, "", nil)
		a := r.object()
		end, _ := a["expires_at"].(float64)
		ok := e == nil && r.status == 200 && len(r.headers.Values("Set-Cookie")) == 0 && len(a) == 6 && a["account"] == j.Account && a["address"] == x.Address && a["chain_id"] == float64(x.Chain) && a["session_id"] == s.id && a["scope"] == "sign_in_only" && end > float64(time.Now().Unix()) && end <= float64(min(expires, until))
		cleanup, cancel := s.cleanup(x.base(), c)
		defer cancel()
		v.session = cleanup
		logout, logoutErr := v.exchange("POST", "/siwe/logout", c, "", nil)
		// A lost reply must not consume the readback opportunity. A 401
		// confirms rejection of this cookie, not how access ended.
		r, e = v.exchange("GET", "/siwe/session", c, "", nil)
		if e != nil || r.status != 401 || len(r.headers.Values("Set-Cookie")) > 0 {
			return outstanding, uncertain
		}
		if !ok || logoutErr != nil || logout.status != 204 {
			return nil, uncertain
		}
		return object{"id": s.id, "message_sha256": hash(wire), "scope": "sign_in_only", "logged_out": true}, nil
	}, nil
}
