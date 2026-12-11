package stablemerch

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/eth"
)

// Sign-In-With-X (x402's SIWX extension): the server answers 402 with a challenge under
// extensions["sign-in-with-x"]; the client signs it as an EIP-4361 (SIWE) message with an
// Ethereum account (EIP-191 personal_sign) and sends the signed challenge back, base64 JSON, in
// the SIGN-IN-WITH-X header. Checked against @x402/extensions 2.33.0 in siwx_test.go.

// HeaderSIWX is the request header carrying the signed challenge.
const HeaderSIWX = "SIGN-IN-WITH-X"

// Challenge is the server's SIWX extension.
type Challenge struct {
	Info            ChallengeInfo    `json:"info"`
	SupportedChains []SupportedChain `json:"supportedChains"`
}

type ChallengeInfo struct {
	Domain         string   `json:"domain"`
	URI            string   `json:"uri"`
	Statement      *string  `json:"statement,omitempty"`
	Version        string   `json:"version"`
	Nonce          string   `json:"nonce"`
	IssuedAt       string   `json:"issuedAt"`
	ExpirationTime *string  `json:"expirationTime,omitempty"`
	NotBefore      *string  `json:"notBefore,omitempty"`
	RequestID      *string  `json:"requestId,omitempty"`
	Resources      []string `json:"resources,omitempty"`
}

type SupportedChain struct {
	ChainID         string `json:"chainId"`
	Type            string `json:"type"`
	SignatureScheme string `json:"signatureScheme,omitempty"`
}

// Payload is the signed challenge.
type Payload struct {
	Domain          string   `json:"domain"`
	Address         string   `json:"address"`
	Statement       *string  `json:"statement,omitempty"`
	URI             string   `json:"uri"`
	Version         string   `json:"version"`
	ChainID         string   `json:"chainId"`
	Type            string   `json:"type"`
	Nonce           string   `json:"nonce"`
	IssuedAt        string   `json:"issuedAt"`
	ExpirationTime  *string  `json:"expirationTime,omitempty"`
	NotBefore       *string  `json:"notBefore,omitempty"`
	RequestID       *string  `json:"requestId,omitempty"`
	Resources       []string `json:"resources,omitempty"`
	SignatureScheme string   `json:"signatureScheme,omitempty"`
	Signature       string   `json:"signature"`
}

// SIWEMessage is the EIP-4361 text for info, signed by address on an eip155 chain, laid out
// exactly as @signinwithethereum/siwe's prepareMessage does.
func SIWEMessage(info ChallengeInfo, address, chainID string) (string, error) {
	num, ok := strings.CutPrefix(chainID, "eip155:")
	if !ok || num == "" {
		return "", fmt.Errorf("not an EVM chain id: %q", chainID)
	}
	head := info.Domain + " wants you to sign in with your Ethereum account:\n" + address
	lines := []string{"URI: " + info.URI, "Version: " + info.Version, "Chain ID: " + num, "Nonce: " + info.Nonce}
	if info.IssuedAt != "" {
		lines = append(lines, "Issued At: "+info.IssuedAt)
	}
	if info.ExpirationTime != nil {
		lines = append(lines, "Expiration Time: "+*info.ExpirationTime)
	}
	if info.NotBefore != nil {
		lines = append(lines, "Not Before: "+*info.NotBefore)
	}
	if info.RequestID != nil {
		lines = append(lines, "Request ID: "+*info.RequestID)
	}
	if info.Resources != nil {
		r := []string{"Resources:"}
		for _, x := range info.Resources {
			r = append(r, "- "+x)
		}
		lines = append(lines, strings.Join(r, "\n"))
	}
	if info.Statement == nil {
		head += "\n\n"
	} else {
		head = head + "\n\n" + *info.Statement + "\n"
	}
	return head + "\n" + strings.Join(lines, "\n"), nil
}

// Sign answers c for requestURL with account a. It refuses a challenge not bound to requestURL's
// origin (so a redirect cannot get the account to sign in elsewhere) and picks the first EVM chain
// the server accepts with an ordinary account (eip191).
func Sign(c Challenge, a *eth.Account, requestURL string) (string, error) {
	u, err := url.Parse(requestURL)
	if err != nil {
		return "", err
	}
	if c.Info.Domain != u.Host {
		return "", fmt.Errorf("sign-in challenge is for %q, not %q", c.Info.Domain, u.Host)
	}
	cu, err := url.Parse(c.Info.URI)
	if err != nil || cu.Scheme != u.Scheme || cu.Host != u.Host {
		return "", fmt.Errorf("sign-in challenge uri %q is not on %s://%s", c.Info.URI, u.Scheme, u.Host)
	}
	var chain *SupportedChain
	for i, sc := range c.SupportedChains {
		if strings.HasPrefix(sc.ChainID, "eip155:") && sc.Type == "eip191" &&
			(sc.SignatureScheme == "" || sc.SignatureScheme == "eip191") {
			chain = &c.SupportedChains[i]
			break
		}
	}
	if chain == nil {
		return "", fmt.Errorf("the server accepts no EVM account sign-in (eip191)")
	}
	msg, err := SIWEMessage(c.Info, a.Hex(), chain.ChainID)
	if err != nil {
		return "", err
	}
	p := Payload{Domain: c.Info.Domain, Address: a.Hex(), Statement: c.Info.Statement, URI: c.Info.URI,
		Version: c.Info.Version, ChainID: chain.ChainID, Type: chain.Type, Nonce: c.Info.Nonce,
		IssuedAt: c.Info.IssuedAt, ExpirationTime: c.Info.ExpirationTime, NotBefore: c.Info.NotBefore,
		RequestID: c.Info.RequestID, Resources: c.Info.Resources, SignatureScheme: chain.SignatureScheme,
		Signature: a.PersonalSign([]byte(msg))}
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
