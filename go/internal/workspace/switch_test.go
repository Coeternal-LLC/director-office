package workspace

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func stage(t *testing.T, w *broker, name, old string) string {
	t.Helper()
	w.switchDir = t.TempDir()
	if e := os.Chmod(w.switchDir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(w.switchDir, name)
	if e := os.WriteFile(path, []byte(old), 0600); e != nil {
		t.Fatal(e)
	}
	w.Secrets["other"] = hash("second")
	return path
}
func TestClientModelPreservesSignedIdentity(t *testing.T) {
	pk, sk, _ := ed25519.GenerateKey(nil)
	witness, _, _ := ed25519.GenerateKey(nil)
	body := object{"schema": "coeternal.director-routes/v1", "principal": "Creator", "director": "office/test", "weights_sha256": hash("model"), "charter_sha256": hash("charter"), "params_sha256": hash("params"), "direct_key_sha256": hash(hash("test")), "relay_key_sha256": hash(hash("second")), "cap_evidence_sha256": hash("budget"), "witness": signing.PublicKeyLine(witness, ""), "issued_at": time.Now().Unix(), "expires": time.Now().Unix() + 600}
	binding := fingerprint(body)
	signed := func(side string) object {
		copy := object{"first": side}
		for k, v := range body {
			copy[k] = v
		}
		wire, _ := jcs.Marshal(copy)
		return object{"body": copy, "signature": signing.SSHSign(sk, "coeternal-director-routes-v1", wire)}
	}
	x := clientMove{Client: "model", From: "direct", To: "relay", Frozen: hash("archive"), Identity: binding, Secondary: "other", Direct: signed("direct"), Relay: signed("relay")}
	j := testJob("switch-client", x)
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "inference.phala.com":
			if r.Header.Get("Authorization") != "Bearer "+hash("test") {
				t.Fatal("direct key")
			}
			return reply(200, object{"data": []object{{"id": "office/test"}}})
		case "openrouter.ai":
			if r.Header.Get("Authorization") != "Bearer "+hash("second") {
				t.Fatal("relay key")
			}
			return reply(200, object{"data": object{"id": "office/test", "endpoints": []object{{"provider_name": "Phala", "status": 0}}}})
		}
		t.Fatal("unapproved endpoint")
		return nil, nil
	})
	w.routeKey = signing.PublicKeyLine(pk, "")
	old, _ := jcs.Marshal(x.Direct)
	next, _ := jcs.Marshal(x.Relay)
	path := stage(t, w, "routes.json", string(old))
	c := new(control)
	out, e := c.run(w, "reserve")
	installed, _ := os.ReadFile(path)
	if e != nil || out["state"] != "recorded" || !bytes.Equal(next, installed) || c.plan.Company != "creator" {
		t.Fatal(e, out)
	}
	j.Operation = "confirm-client"
	w.Jobs["trial"] = j
	if out, e = c.run(w, "reserve"); e != nil || out["state"] != "recorded" {
		t.Fatal("readback failed", e)
	}
	body["weights_sha256"] = hash("different")
	x.Relay = signed("relay")
	j.Args = args(x)
	if _, _, e = w.compile(j); e == nil {
		t.Fatal("altered signed model accepted")
	}
}
func TestClientStampRequiresFinalBlockAndNoPendingNonce(t *testing.T) {
	x := clientMove{Client: "stamp", From: "base", To: "publicnode", Frozen: hash("archive"), Wallet: "0x" + strings.Repeat("a", 40), Tx: "0x" + hash("tx"), Anchor: hash("record")}
	block := "0x" + hash("block")
	x.Identity = fingerprint([]any{x.Tx, block, x.Anchor, "0x2"})
	j := testJob("switch-client", x)
	j.Credential = ""
	for _, mode := range []string{"ok", "pending", "unfinalized", "drift"} {
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			var rpc object
			json.NewDecoder(r.Body).Decode(&rpc)
			if r.Header.Get("Authorization") != "" {
				t.Fatal("stamp credential")
			}
			var v any
			switch rpc["method"] {
			case "eth_chainId":
				v = "0x2105"
			case "eth_getTransactionByHash":
				v = object{"hash": x.Tx, "chainId": "0x2105", "from": x.Wallet, "to": x.Wallet, "value": "0x0", "input": "0x" + hex.EncodeToString([]byte(entry.AnchorPrefix)) + x.Anchor, "blockHash": block, "blockNumber": "0x20", "nonce": "0x1"}
			case "eth_getTransactionReceipt":
				v = object{"transactionHash": x.Tx, "blockHash": block, "blockNumber": "0x20", "status": "0x1"}
			case "eth_getBlockByNumber":
				v = object{"hash": block, "number": "0x20", "transactions": []string{x.Tx}}
				if mode == "unfinalized" && array(rpc["params"])[0] == "finalized" {
					obj(v)["number"] = "0x1"
				}
			case "eth_getTransactionCount":
				v = "0x2"
				if mode == "pending" && array(rpc["params"])[1] == "pending" {
					v = "0x3"
				}
			default:
				t.Fatal("unexpected RPC")
			}
			return reply(200, object{"id": 1, "jsonrpc": "2.0", "result": v})
		})
		old := string(args(object{"ANCHOR_CHAIN_ID": 8453, "ANCHOR_RPC_URL": providers["base"]}))
		if mode == "drift" {
			old = "new owner selection"
		}
		path := stage(t, w, "client.json", old)
		out, e := new(control).run(w, "reserve")
		installed, _ := os.ReadFile(path)
		if e != nil || (out["state"] == "recorded") != (mode == "ok") || (string(installed) != old) != (mode == "ok") {
			t.Fatal(mode, e, out)
		}
	}
}
func TestProviderGitArchiveAndOpenWork(t *testing.T) {
	commit := strings.Repeat("a", 40)
	work := []string{fingerprint([]any{false, "Issue", "abc"})}
	x := clientMove{Client: "git", From: "github", To: "gitlab", Github: "a/project", Gitlab: "b/project", GithubID: 1, GitlabID: 2, Frozen: hash("archive"), Identity: fingerprint([]any{"main", "private", object{"branches/main": commit}, work}), Secondary: "other"}
	j := testJob("switch-client", x)
	for _, mode := range []string{"ok", "mismatch", "unprotected"} {
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			gh := r.URL.Host == "api.github.com"
			switch filepath.Base(r.URL.Path) {
			case "branches":
				return reply(200, []object{{"name": "main", "protected": mode != "unprotected", "commit": object{"id": commit, "sha": commit}}})
			case "tags", "merge_requests":
				return reply(200, []object{})
			case "issues":
				if gh {
					return reply(200, []object{{"title": "Issue", "body": "abc", "number": 1, "state": "open"}})
				}
				if mode == "mismatch" {
					return reply(200, []object{})
				}
				return reply(200, []object{{"title": "Issue", "description": "abc", "iid": 7, "state": "opened"}})
			default:
				if gh {
					return reply(200, object{"id": 1, "full_name": x.Github, "visibility": "private", "default_branch": "main", "archived": false, "disabled": false, "has_issues": true})
				}
				return reply(200, object{"id": 2, "path_with_namespace": x.Gitlab, "visibility": "private", "default_branch": "main", "archived": false, "issues_enabled": true, "merge_requests_enabled": true})
			}
		})
		stage(t, w, "remote.gitconfig", "[remote \"origin\"]\n\turl = https://github.com/a/project.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
		out, e := new(control).run(w, "reserve")
		if e != nil || (out["state"] == "recorded") != (mode == "ok") {
			t.Fatal(mode, e, out)
		}
	}
}
func TestDedicatedSupportAndRegistrarMoves(t *testing.T) {
	for _, mode := range []string{"mail", "domain", "changed-record", "dnssec"} {
		mail := mode == "mail" || mode == "changed-record"
		x := siteMove{Account: "synthetic", Token: "token", Zone: "zone", Domain: "example.com", Inventory: fingerprint(object{}), Vendor: "vendor", Frozen: hash("archive")}
		if mail {
			x.Previous = []string{"old.mail.test"}
			x.Next = []string{"new.mail.test"}
			x.Record = "mx"
			x.Receiving = handle
		} else {
			x.Previous = []string{"one.old.test", "two.old.test"}
			x.Next = []string{"one.new.test", "two.new.test"}
			x.Expiry = "2035-02-01"
			x.Prepaid = hash("prepaid")
			x.EPP = "authorization"
		}
		j := testJob("switch-mail", x)
		if !mail {
			j.Operation = "switch-domain"
			j.Account = "prepaid"
			j.Maximum = 1300
		}
		moved := false
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			name := x.Domain
			if mail {
				name = "support." + x.Domain
			}
			target := x.Previous
			if moved {
				target = x.Next
			}
			var v any
			switch r.URL.Host {
			case "api.cloudflare.com":
				if r.Header.Get("Authorization") != "Bearer "+hash("test") {
					t.Fatal("wrong cloud credential")
				}
				switch r.URL.Path {
				case "/client/v4/accounts/synthetic/tokens/verify":
					v = object{"id": "token", "status": "active"}
				case "/client/v4/zones/zone":
					state := "active"
					if !mail && !moved {
						state = "pending"
					}
					v = object{"id": "zone", "name": x.Domain, "account": object{"id": "synthetic"}, "type": "full", "paused": false, "status": state, "name_servers": x.Next}
				case "/client/v4/zones/zone/dns_records":
					rows := []any{}
					if mail {
						rows = append(rows, object{"id": "mx", "name": name, "type": "MX", "priority": 10, "content": target[0]})
					}
					if mode == "changed-record" {
						rows = append(rows, object{"id": "unknown", "name": x.Domain})
					}
					return reply(200, object{"result_info": object{"total_count": len(rows)}, "success": true, "result": rows})
				case "/client/v4/zones/zone/dns_records/mx":
					if r.Method != "PATCH" || moved {
						t.Fatal("unexpected mail mutation")
					}
					moved = true
					v = object{"id": "mx", "type": "MX", "name": name, "priority": 10, "content": x.Next[0]}
				default:
					t.Fatal("unexpected cloud path")
				}
				return reply(200, object{"success": true, "result": v})
			case "dns.google":
				if r.Header.Get("Authorization") != "" {
					t.Fatal("credential on public DNS")
				}
				q := r.URL.Query().Get("type")
				k := map[string]int{"NS": 2, "DS": 43, "MX": 15}[q]
				answers := []object{}
				if q == "MX" {
					target = []string{"10 " + target[0]}
				}
				if q != "DS" || mode == "dnssec" {
					for _, a := range target {
						answers = append(answers, object{"type": k, "name": name + ".", "data": a + "."})
					}
				}
				return reply(200, object{"Status": 0, "TC": false, "Question": []object{{"type": k, "name": name + "."}}, "Answer": answers})
			case "api.resend.com":
				if r.Header.Get("Authorization") != "Bearer "+hash("vendor") {
					t.Fatal("wrong mail credential")
				}
				return reply(200, object{"object": "domain", "id": handle, "name": name, "capabilities": object{"receiving": "enabled"}, "records": []object{{"record": "Receiving", "type": "MX", "value": x.Next[0], "priority": 10, "status": "verified"}}, "status": "verified"})
			case "www.namesilo.com":
				if r.URL.Query().Get("key") != hash("vendor") {
					t.Fatal("wrong registrar credential")
				}
				op := filepath.Base(r.URL.Path)
				data := object{"code": 300}
				switch op {
				case "getPrices":
					data["com"] = object{"transfer": 13}
				case "getAccountBalance":
					data["balance"] = 13
				case "transferDomain":
					if moved || r.URL.Query().Get("auth") == "" || r.URL.Query().Get("ns1") != x.Next[0] || r.URL.Query().Get("auto_renew") != "0" {
						t.Fatal("bad transfer")
					}
					moved = true
					data["order_amount"] = 13
					data["domain"] = x.Domain
				case "getDomainInfo":
					data["status"] = "Active"
					data["expires"] = x.Expiry
					data["auto_renew"] = "No"
				default:
					t.Fatal("unexpected registrar call")
				}
				return reply(200, object{"request": object{"operation": op}, "reply": data})
			}
			return nil, invalid
		})
		w.Secrets["vendor"] = hash("vendor")
		w.Secrets["authorization"] = hash("authorization")
		ctl := new(control)
		out, e := ctl.run(w, "reserve")
		if e != nil || moved != (mode == "mail" || mode == "domain") || moved != (out["state"] == "recorded") {
			t.Fatal(mode, e, out)
		}
		if !moved {
			continue
		}
		j.Operation = "confirm-" + mode
		j.Maximum = 0
		x.EPP = ""
		j.Args = args(x)
		w.Jobs["trial"] = j
		if out, e = ctl.run(w, "reserve"); e != nil || out["state"] != "recorded" {
			t.Fatal("readback", mode, e, out)
		}
	}
}
