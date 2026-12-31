# Director routing in the Go application

The server calls [configuredDirector](../../server/routing.go) once at startup and installs the resulting `office.Model` on the Office. The routed client also implements `office.ToolModel`. Manager and Auditor clients keep their own settings.

With all route settings absent the existing client is used. A configured but unavailable route must fail startup or return a failed model call. Never catch a routing error by constructing another endpoint. The following requirements come from the Rust Director route protocol.

- `DIRECTOR_ROUTES` names an absolute private directory. It contains the authority-signed `routes.json` and the independent witness exchange. Use mode 0700 on the directory, 0600 on files. A `halt` entry suspends routing.
- `DIRECTOR_ROUTE_AUTHORITY` is the pinned Creator OpenSSH Ed25519 public key. The policy has a different Ed25519 witness. The existing signing package verifies SSHSIG over JCS bytes. This process receives neither private signing key.
- `MODEL_BASE_URL` must be the pinned Phala endpoint. Use a separate approved `DIRECTOR_RELAY_API_KEY` for the pinned OpenRouter endpoint. The exact model, approved settings, credential hashes, instruction file, weights and cap evidence are in the signed [plan](routing.go). Provider or model substitution is forbidden.
- The [evidence exchange](evidence.go) writes a new private `<sha256>.request` and waits up to 20 seconds for the witness's matching `<sha256>.proof`. The namespaces are `coeternal-director-routes-v1` and `coeternal-director-route-receipt-v1`. A successful HTTP response alone never releases an answer. Keep independent verification of model identity, actual compute, spending limits and rollback protection outside the application.

The Go adapter deliberately tightens the reference retry behavior. Relay-first requests never fall back to direct. A direct request may try the same model on the pinned relay once, only after an explicit HTTP 429 or 503 refusal with an empty or error-only JSON object and no receipt identifier. Neither route follows redirects or ambient proxies. On missing evidence the Office gets a failed call with a response commitment.

Run from the repository root with `GOPROXY=off go test -race -cover ./go/internal/model ./go/internal/routing` and `GOPROXY=off go vet ./go/internal/model ./go/internal/routing`. The tests use synthetic keys, loopback HTTP and temporary private files. They exercise policy rotation, signed bindings, receipt lookup, timeouts and denials. Live provider availability, witness behavior, deployment and custody still need independent evidence.


## Dedicated machine

For a pre-provisioned private IPv4 machine, select `first: machine` in the signed plan. Set `machine` to the exact HTTPS model base `https://<private-ip>/v1`. Pin the DER leaf in `certificate_sha256`, set `DIRECTOR_MACHINE` to its absolute path and use a distinct machine-only endpoint key. Omit the relay and provider fields. The machine must serve the exact configured model over TLS 1.3. A fresh signed readiness proof binds the input digest, endpoint, certificate and approved workload before disclosure. A separate proof binds the result. The witness must independently establish identity, isolation, availability and resource limits. Only commitments are sent to it.

The operator controls provisioning and shutdown. The Office has no cloud administrator credential. A missing witness or unavailable machine stops the call. The local paired TLS test uses a synthetic server and two fixture signatures.
