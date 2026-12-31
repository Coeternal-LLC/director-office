package gateway

import "strings"

type object = map[string]any

// The only values interpolated into CEL are a validated listener authority
// and literal paths. Comma-joined duplicate credential headers fail closed.
func routes(host, dial, upstreamHost, secret string) []object {
	private := secret != ""
	rules := []object{{"handle": []object{{"handler": "request_body", "max_size": BodyLimit}}}}
	timeout := "180s"
	if private {
		timeout = "90s"
	}
	transport := object{"protocol": "http", "versions": []string{"1.1"}, "compression": false,
		"keep_alive": object{"enabled": false}, "dial_timeout": "5s", "response_header_timeout": timeout,
		"read_timeout": "90s", "write_timeout": "20s"}
	var blocked []object
	for _, name := range []string{"Transfer-Encoding", "Trailer", "Upgrade", "Content-Encoding"} {
		blocked = append(blocked, object{"header": object{name: []string{}}})
	}
	for _, path := range []string{"/catalog", "/draft", "/receipts/"} {
		method := "GET"
		clauses := []string{"{http.request.hostport} == '" + host + "'"}
		if path == "/receipts/" {
			if !private {
				continue
			}
			clauses = append(clauses, "size({http.request.orig_uri}) == 74 && {http.request.orig_uri}.matches('^/receipts/[0-9a-f]+$')")
		} else {
			clauses = append(clauses, "{http.request.orig_uri} == '"+path+"'")
		}
		set := map[string][]string{"Host": {upstreamHost}, "User-Agent": {""}}
		if private {
			set["Authorization"] = []string{"Bearer " + secret}
			if path == "/draft" {
				clauses = append(clauses, "size({http.request.header.Idempotency-Key}) == 64 && {http.request.header.Idempotency-Key}.matches('^[0-9a-f]+$')")
				set["Idempotency-Key"] = []string{"{http.request.header.Idempotency-Key}"}
			}
		} else {
			clauses = append(clauses, "size({http.request.header.Authorization}) == 71 && {http.request.header.Authorization}.matches('^Bearer [0-9a-f]+$')",
				"size({http.request.header.X-Office-Approval}) <= 20 && {http.request.header.X-Office-Approval}.matches('^(0|[1-9][0-9]*)$')")
			set["Authorization"] = []string{"{http.request.header.Authorization}"}
			set["X-Office-Approval"] = []string{"{http.request.header.X-Office-Approval}"}
		}
		if path == "/draft" {
			method = "POST"
			clauses = append(clauses, "{http.request.header.Content-Type} == 'application/json'",
				"{http.request.header.Content-Length}.matches('^[1-9][0-9]*$') && size(bytes({http.request.body})) == int({http.request.header.Content-Length})")
			set["Content-Type"] = []string{"application/json"}
		} else {
			clauses = append(clauses, "({http.request.header.Content-Length} == '' || {http.request.header.Content-Length} == '0') && size(bytes({http.request.body})) == 0")
		}
		proxy := object{"handler": "reverse_proxy", "transport": transport, "request_buffers": BodyLimit + 1, "upstreams": []object{{"dial": dial}},
			"headers": object{"request": object{"delete": []string{"*"}, "set": set},
				"response": object{"delete": []string{"*"}, "set": map[string][]string{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}}},
			"handle_response": []object{{"match": object{"status_code": []int{101, 3}}, "routes": []object{reject(502)}}}}
		rules = append(rules, object{"match": []object{{"method": []string{method}, "expression": strings.Join(clauses, " && "), "not": blocked}},
			"handle": []object{proxy}, "terminal": true})
	}
	return append(rules, reject(403))
}

func reject(status int) object {
	return object{"handle": []object{{"handler": "static_response", "status_code": status}}}
}

func server(listen string, rules []object) object {
	return object{"listen": []string{listen}, "protocols": []string{"h1"}, "automatic_https": object{"disable": true},
		"read_header_timeout": "5s", "read_timeout": "20s", "write_timeout": "210s", "idle_timeout": "15s",
		"max_header_bytes": 16384, "routes": rules}
}

func (start launch) config(dispatch string) (object, error) {
	host, err := ManagerHost(start.Address)
	if err != nil {
		return nil, err
	}
	target, err := supplier(start.Origin, start.Address)
	if err != nil {
		return nil, err
	}
	return object{"admin": object{"disabled": true, "config": object{"persist": false}},
		"logging": object{"logs": object{"default": object{"writer": object{"output": "discard"}}}},
		"apps": object{"http": object{"servers": object{
			"manager":  server(start.Address, routes(host, "unix/"+start.Gate, gateHost, "")),
			"dispatch": server("unix/"+dispatch+"|0600", routes(dispatchHost, target, target, start.Secret)),
		}}}}, nil
}
