package workspace

import (
	"net/http"
	"testing"
)

func TestPrepaidRenewalChecksExpiryPriceAndFunds(t *testing.T) {
	x := domainOrder{Domain: "fixture.example.com", Prepaid: hash("terms"), Prior: "2030-04-05", Price: 1500, Renewal: 1500}
	j := testJob("prepaid-renew", x)
	j.Account = "prepaid"
	j.Maximum = 1500
	for _, mode := range []string{"ok", "extra", "expired", "price"} {
		sent := false
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != "www.namesilo.com" || r.URL.Query().Get("key") != hash("test") {
				t.Fatal("registrar credentials")
			}
			op := r.URL.Path[len("/api/"):]
			result := object{"code": 300}
			switch op {
			case "getPrices":
				result["com"] = object{"renew": "15"}
				if mode == "price" {
					result["com"] = object{"renew": "16"}
				}
			case "getDomainInfo":
				result["status"] = "Active"
				result["auto_renew"] = "No"
				result["expires"] = x.Prior
				if sent {
					result["expires"] = "2031-04-05"
				}
				if mode == "expired" {
					result["expires"] = "2029-01-01"
				}
			case "getAccountBalance":
				result["balance"] = 15
				if mode == "extra" {
					result["balance"] = 15.01
				}
			case "renewDomain":
				if sent || r.URL.Query().Get("domain") != x.Domain {
					t.Fatal("bad renewal")
				}
				sent = true
				result["order_amount"] = 15
				result["domain"] = x.Domain
			default:
				t.Fatal(op)
			}
			return reply(200, object{"request": object{"operation": op}, "reply": result})
		})
		if _, _, e := w.compile(j); e == nil {
			t.Fatal("nested domain")
		}
		x.Domain = "fixture.com"
		j.Args = args(x)
		w.Jobs["trial"] = j
		out, e := new(control).run(w, "reserve")
		if e != nil || sent != (mode == "ok") || (out["state"] == "recorded") != sent {
			t.Fatal(mode, e, out)
		}
		x.Domain = "fixture.example.com"
		j.Args = args(x)
	}
}
func TestQueueCloudflareScope(t *testing.T) {
	x := resource{Token: "token", Exposure: hash("bound"), Zone: "zone", Domain: "example.test", Project: "shop", Resource: "queue", Consumer: "pull", Value: hash(`{"message":"sale"}`)}
	j := testJob("consume", x)
	for _, mode := range []string{"ok", "wrong-body", "forwarder", "withdraw"} {
		ctl := new(control)
		ack := false
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			var v any
			switch r.URL.Path {
			case "/client/v4/accounts/synthetic/tokens/verify":
				v = object{"id": "token", "status": "active"}
			case "/client/v4/zones/zone":
				v = object{"id": "zone", "name": "example.test", "account": object{"id": "synthetic"}}
			case "/client/v4/accounts/synthetic/queues/queue":
				c := object{"consumer_id": "pull", "type": "http_pull"}
				if mode == "forwarder" {
					c["service"] = "other"
				}
				v = object{"queue_id": "queue", "queue_name": "spirit-shop", "consumers_total_count": 1, "consumers": []object{c}}
			case "/client/v4/accounts/synthetic/queues/queue/messages/pull":
				m := object{"id": "msg", "lease_id": "private", "body": `{"message":"sale"}`}
				if mode == "wrong-body" {
					m["body"] = "extra"
				}
				if mode == "withdraw" {
					ctl.revoked = true
				}
				v = object{"messages": []object{m}}
			case "/client/v4/accounts/synthetic/queues/queue/messages/ack":
				ack = true
				v = object{"ackCount": 1, "retryCount": 0}
			default:
				t.Fatal(r.URL.Path)
			}
			return reply(200, object{"success": true, "result": v})
		})
		out, e := ctl.run(w, "reserve")
		if e != nil || ack != (mode == "ok") || ack != (out["state"] == "recorded") {
			t.Fatal(e, mode, ack)
		}
	}
}
