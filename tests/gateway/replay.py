"""Exercise the real Office process, Caddy and signing with loopback-only fixtures."""
import argparse
import concurrent.futures
import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
BIN = Path(__file__).resolve().parents[2] / "target" / "bin"
OFFICE = Path(os.environ.get("OFFICE_BIN", BIN / "director-office")).resolve()
CADDY = Path(os.environ["CADDY"]).resolve()
DRAFT = {"shop": "spirit-lab", "artwork": "demo", "variants": ["A"], "publish": False}


def encoded(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def request(where, path, key, body=None, approval=None):
    headers = {"Authorization": "Bearer " + key}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if approval is not None:
        headers["X-Office-Approval"] = str(approval)
    with contextlib.closing(http.client.HTTPConnection(HOST, where, timeout=180)) as c:
        c.request("GET" if body is None else "POST", path,
                  None if body is None else encoded(body), headers)
        r = c.getresponse()
        raw = r.read()
        return r.status, json.loads(raw) if raw.startswith(b"{") else {}


class Endpoint(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, BrokenPipeError):
            self.close_connection = True

    def operation(self):
        lab = self.server.lab
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        code = 200
        if isinstance(self.server, socketserver.UnixStreamServer):
            if self.path == "/v1/GetKey":
                result = {"key": lab.seed}
            elif self.path == "/v1/Info":
                result = {"app_id": "local-test", "instance_id": "test", "compose_hash": "test"}
            elif self.path == "/v1/Attest":
                result = {"attestation": "synthetic-quote"}
            else:
                code, result = 404, {}
        elif self.path == "/manager/chat/completions":
            msg = json.loads(body)
            if msg["messages"][-1]["role"] == "tool":
                response = {"role":"assistant","content":"The requested test calls have finished."}
            else:
                names = {item["function"]["name"] for item in msg["tools"]}
                require(names == {"gateway_catalog", "gateway_draft"}, "unexpected tool list")
                calls = [{"id":f"demo-call-{i}","type":"function","function":{
                    "name":name, "arguments":json.dumps({"authorization_seq":seq})}}
                    for i, (name,seq) in enumerate(lab.tool_calls)]
                response = {"role":"assistant", "content":"", "tool_calls":calls}
            result = {"id":"synthetic-manager", "choices":[{"message":response}]}
        elif self.path == "/chat/completions":
            result = {"id": "synthetic", "choices": [{"message": {
                "role": "assistant", "content": "DECISION: authorize"}}]}
        elif self.headers.get_all("Authorization") != ["Bearer " + lab.secret]:
            lab.errors.append("wrong supplier credential")
            code, result = 401, {}
        elif self.command == "GET" and self.path == "/catalog":
            lab.reads += 1
            result = {"items": ["A", "B"]}
        elif self.command == "GET" and self.path.startswith("/receipts/"):
            lab.lookups += 1
            result = lab.receipts.get(self.path.split("/")[-1], {})
            if lab.mismatch:
                result = dict(result, account="different-shop")
            if not result:
                code = 404
        elif self.command == "POST" and self.path == "/draft":
            key = self.headers.get("Idempotency-Key")
            lab.posts.append(key)
            # Count physical requests, even when a real supplier would deduplicate.
            if key not in lab.operations or body != encoded(DRAFT):
                lab.errors.append("wrong key or body")
            rows = lab.history()
            if not any(e["kind"] == "intent" and e["action"] == "gateway request"
                       and e["input"]["operation_id"] == key and len(e["signatures"]) == 2
                       for e in rows):
                lab.errors.append("supplier received work before a durable intent")
            head = json.loads((lab.home / "checkpoint/head.json").read_bytes())
            if head["sha256"] != rows[-1]["entry_sha256"]:
                lab.errors.append("checkpoint was behind at dispatch")
            result = {"operation_id": key, "body_sha256": digest(body), "account": DRAFT["shop"],
                      "status": "accepted", "receipt_id": "demo-" + str(len(lab.posts))}
            lab.receipts[key] = result
            if lab.mode == "lost":
                self.close_connection = True
                return
            if lab.mode == "crash":
                lab.received.set()
                lab.release.wait(120)
        else:
            lab.errors.append("unexpected supplier route")
            code, result = 404, {}
        data = encoded(result)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET = operation


class Lab:
    def __init__(self, home):
        self.home = home
        self.office, self.manager = port(), port()
        require(self.office != self.manager, "port collision")
        self.caller, self.holder, self.secret, self.seed = [secrets.token_hex(32) for _ in range(4)]
        self.mode = "ok"
        self.reads = self.lookups = 0
        self.mismatch = False
        self.operations, self.posts, self.errors, self.receipts = set(), [], [], {}
        self.received, self.release = threading.Event(), threading.Event()
        self.process = None
        self.log = home / "data/entries.jsonl"
        (home / "charter").write_text("Local supplier exercise. Fictional drafts only.")
        (home / "credential").write_text(self.secret)
        (home / "credential").chmod(0o600)

    def history(self):
        return [json.loads(line) for line in self.log.read_bytes().splitlines()]

    def launch(self, **override):
        cfg = dict(HOME=str(self.home), TMPDIR=str(self.home),
                   DATA_DIR=str(self.home / "data"), LISTEN=f"{HOST}:{self.office}", ANCHOR="off",
                   CHARTER_PATH=str(self.home / "charter"), DSTACK_SOCKET=str(self.home / "d.sock"),
                   TRIGGER_TOKENS_SHA256=json.dumps({"fixture": digest(self.caller.encode())}),
                   MODEL_NAME="test", MODEL_BASE_URL=self.origin, MODEL_API_KEY=secrets.token_hex(32),
                   GATEWAY_CADDY=str(CADDY), GATEWAY_CADDY_SHA256=digest(CADDY.read_bytes()),
                   GATEWAY_STATE_DIR=str(self.home / "checkpoint"),
                   GATEWAY_SECRET_FILE=str(self.home / "credential"), GATEWAY_ACCOUNT=DRAFT["shop"],
                   GATEWAY_LISTEN=f"{HOST}:{self.manager}", GATEWAY_SUPPLIER=self.origin)
        if getattr(self, "use_manager", False):
            cfg.update(GATEWAY_MANAGER_FILE=str(self.home/"manager.key"),
                       MANAGER_BASE_URL=self.origin+"/manager",
                       MANAGER_BRIEF_PATH=str(self.home/"brief"),
                       MANAGER_API_KEY=secrets.token_hex(32))
        cfg.update(override)
        return subprocess.Popen([OFFICE, "--no-fulfillment"], cwd=self.home, env=cfg,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

    def start(self):
        self.process = self.launch()
        until = time.monotonic() + 120
        while time.monotonic() < until:
            require(self.process.poll() is None, "Office failed to start")
            try:
                status, health = request(self.office, "/health", self.caller)
                if status == 200 and health.get("gateway") and health["signed"]:
                    self.scopes = request(self.office, "/gateway/scopes", self.caller)[1]
                    return
            except OSError:
                pass
            time.sleep(0.1)
        raise RuntimeError("Office health timeout")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)
            until = time.monotonic() + 10
            while time.monotonic() < until:
                with socket.socket() as sock:
                    if sock.connect_ex((HOST, self.manager)) != 0:
                        break
                time.sleep(0.05)
            else:
                raise RuntimeError("orphaned Caddy")

    def propose(self, proposal, status=200):
        code, result = request(self.office, "/decide", self.caller,
                               {"question": "Review this supplier permission.",
                                "context": {"proposal": proposal}})
        require(code == status, f"decision endpoint HTTP {code}")
        if status == 200:
            require(result["outcome"] == "success", "Director failed")
            return result["result_seq"]

    def grant(self, key, expires=None, body=DRAFT, status=200):
        if key:
            self.operations.add(key)
        deadline = expires if expires is not None else int(time.time()*1000)+600000
        utc = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=deadline)
        return self.propose(dict(self.scopes["draft" if key else "catalog"],
                            kind="gateway_grant", manager_sha256=digest(self.holder.encode()),
                            expires_at=utc.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                            operation_id=key, body=body if key else None,
                            body_sha256=digest(encoded(body)) if key else None), status)

    def post(self, seq, body=DRAFT):
        return request(self.manager, "/draft", self.holder, body, seq)

    def reconcile(self, seq):
        return request(self.office, "/gateway/reconcile", self.caller, {"intent_seq":seq})

    def parameters(self):
        self.propose({"kind": "operating_parameters", "manager":{"model":"synthetic-manager"}, "tools": {
            "gateway_" + name: {"manager_sha256": digest(self.holder.encode()),
                                "scope_sha256": self.scopes[name]["scope_sha256"]}
            for name in ("draft","catalog")}})

    def denied_start(self, **override):
        override.setdefault("LISTEN", f"{HOST}:{port()}")
        override.setdefault("GATEWAY_LISTEN", f"{HOST}:{port()}")
        child = self.launch(**override)
        try:
            require(child.wait(60) != 0, "unsafe restart")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

    def outstanding(self):
        return request(self.office, "/gateway/outstanding", self.caller)[1]["intent_seqs"]

    @contextlib.contextmanager
    def partial_upload(self, seq):
        # Require a real 100 Continue. An expired socket is not a policy denial.
        body = encoded(DRAFT)
        headers = (f"POST /draft HTTP/1.1\r\nHost: {HOST}:{self.manager}\r\n"
                   f"Authorization: Bearer {self.holder}\r\nX-Office-Approval: {seq}\r\n"
                   f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                   "Expect: 100-continue\r\nConnection: close\r\n\r\n")
        with socket.create_connection((HOST, self.manager), timeout=35) as client:
            client.sendall(headers.encode())
            with client.makefile("rb") as reply:
                require(reply.readline() == b"HTTP/1.1 100 Continue\r\n"
                        and reply.readline() == b"\r\n", "Caddy didn't start reading")
                client.sendall(body[:1])
                yield
                client.sendall(body[1:])
                require(reply.readline().startswith(b"HTTP/1.1 403 "), "unfinished draft survived")
        require(not self.posts, "old upload reached supplier")

    def check_withdraw(self):
        # Run with release binaries. Decisions must finish within the 20s upload timeout.
        self.start()
        self.parameters()
        key = secrets.token_hex(32)
        old = self.grant(key)
        with self.partial_upload(old):
            self.propose({"kind":"gateway_revoke", "authorization_seq":old})
            restored = self.grant(key)
        print("Withdrawal and new grant during upload: old request denied", flush=True)
        end = int(time.time()*1000) + 12000
        expires = self.grant(secrets.token_hex(32), expires=end)
        with self.partial_upload(expires):
            remaining = end/1000 - time.time()
            require(remaining > 0, "signing took too long for expiry probe")
            time.sleep(remaining + 0.05)
        print("Expiry during upload: old request denied", flush=True)
        # The same logical work can now start under the fresh grant. Once
        # the supplier has accepted it, withdrawal cannot cancel the effect.
        self.mode = "crash"
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            inflight = pool.submit(self.post, restored)
            try:
                require(self.received.wait(90), "new permission did not take effect")
                self.propose({"kind":"gateway_revoke", "authorization_seq":restored})
                require(self.post(restored)[0] == 403, "further use after withdrawal")
            finally:
                self.release.set()
            require(inflight.result(timeout=90)[0] == 200, "accepted result lost")
        require(self.posts == [key] and not self.errors, "wrong supplier history")
        print("Fresh request accepted once, completed after withdrawal", flush=True)
        self.stop()
        subprocess.run([Path(os.environ.get("VERIFY_BIN", BIN/"verify")), "-signatures","-q",self.log],
                       check=True)

    def check_manager(self):
        self.use_manager = True
        (self.home/"manager.key").write_text(self.holder)
        (self.home/"manager.key").chmod(0o600)
        (self.home/"brief").write_text("Use only the fictional public catalog and approved draft.")
        self.start()
        self.parameters()
        key = secrets.token_hex(32)
        read = self.grant(None)
        write = self.grant(key)
        if opts.lost_manager:
            self.mode = "lost"
        self.tool_calls = [("gateway_catalog",read), ("gateway_draft",write),
                           ("gateway_draft",write)]
        status, result = request(self.office, "/manager/task", self.caller,
                                 {"task":"Check the catalog and save the approved demo draft."})
        if status != 200 or result.get("outcome") != "success":
            print("Manager status", status, "records", len(self.history()), flush=True)
        require(status == 200 and result.get("outcome") == "success", "Manager task failed")
        if opts.lost_manager:
            until = time.monotonic() + 90
            while self.outstanding() and time.monotonic() < until:
                time.sleep(0.2)
            require(self.lookups == 1 and not self.outstanding(),"Manager recovery")
        self.stop()
        rows = self.history()
        outcomes = [r["outcome"] for r in rows if r["kind"] == "result"
                    and r["action"].startswith("manager tool: gateway_")]
        print("Manager tool outcomes", outcomes, "requests", self.reads, len(self.posts), flush=True)
        require(outcomes == ["success","unknown" if opts.lost_manager else "success","failure"], "wrong Manager tool outcomes")
        require(self.reads == 1 and self.posts == [key] and not self.errors, "duplicate Manager effect")
        require(all(s.encode() not in self.log.read_bytes() for s in
                    (self.caller,self.secret,self.holder,self.seed)), "credential in record")
        subprocess.run([Path(os.environ.get("VERIFY_BIN", BIN/"verify")), "-signatures","-q",self.log],
                       check=True)

    def check(self):
        self.start()
        print("Signed Office and Caddy ready", flush=True)
        self.denied_start()
        isolated = {"DATA_DIR":str(self.home/"fresh-data"),
                    "GATEWAY_STATE_DIR":str(self.home/"fresh-checkpoint")}
        self.denied_start(**isolated, GATEWAY_CADDY_SHA256="0"*64)
        self.denied_start(**isolated, GATEWAY_SUPPLIER=self.origin+"?invalid=1")
        self.denied_start(**isolated, DSTACK_SOCKET=str(self.home/"missing.sock"))
        require(not (self.home/"fresh-data/entries.jsonl").exists(), "bad activation changed log")
        require(not (self.home/"fresh-data/.gateway-checkpoint").exists(), "bad activation locked log")
        require(request(self.office, "/gateway/scopes", secrets.token_hex(32))[0] == 401,
                "untrusted caller reached controls")
        key = secrets.token_hex(32)
        self.grant(key, body=dict(DRAFT, publish=True), status=422)
        unbound = self.grant(key)
        require(self.post(unbound)[0] == 403, "grant without operating parameters")
        self.parameters()
        require(self.post(unbound)[0] == 403, "retroactive grant")
        first = self.grant(key)
        require(request(self.manager, "/draft", secrets.token_hex(32), DRAFT, first)[0] == 403,
                "foreign holder")
        require(self.post(first, dict(DRAFT, publish=True))[0] == 403, "publication allowed")
        require(self.post(first, dict(DRAFT, variants=["other"]))[0] == 403, "changed draft")
        require(not self.posts, "unauthorized request reached supplier")
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            codes = sorted(pool.map(lambda _: self.post(first)[0], range(6)))
        print("Concurrent status", codes, "supplier requests", len(self.posts), flush=True)
        require(codes == [200] + [403]*5 and self.posts == [key], "concurrent admission")
        require(self.post(first)[0] == 403, "replay succeeded")
        again = self.grant(key)
        require(self.post(again)[0] == 403, "new grant recycled a used operation")
        self.stop()
        self.start()
        require(self.post(first)[0] == 403 and self.posts == [key], "restart replay")
        print("Reapproval and restart refused the consumed operation", flush=True)

        # The supplier commits and drops the reply. No replay is needed to learn the outcome.
        second = secrets.token_hex(32)
        new = self.grant(second)
        self.mode = "lost"
        self.mismatch = True
        status, value = self.post(new)
        require(status == 502 and value.get("status") == "unknown", "lost reply not held")
        seq = value["intent_seq"]
        require(self.post(new)[0] == 403 and self.posts == [key, second], "lost reply replay")
        until = time.monotonic()+30
        while not self.lookups and time.monotonic() < until:
            time.sleep(0.05)
        require(self.lookups == 1 and self.outstanding() == [seq], "automatic lookup, wrong account")
        self.mismatch = False
        self.propose({"kind":"gateway_revoke","authorization_seq":new})
        require(self.reconcile(seq)[0] == 200, "late receipt was not accepted")
        require(self.reconcile(seq)[0] == 409 and self.posts == [key,second], "receipt reuse")
        print("Lost reply reconciled after revocation, wrong account rejected", flush=True)

        # Kill the Office after a supplier effect but before the result append.
        third = secrets.token_hex(32)
        last = self.grant(third)
        prefix = self.log.read_bytes()
        self.mode = "crash"
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            interrupted = pool.submit(self.post, last)
            try:
                require(self.received.wait(90), "supplier never received the request")
                self.stop()
            finally:
                self.release.set()
            try:
                interrupted.result(timeout=10)
            except (ConnectionError, http.client.RemoteDisconnected):
                pass
        require(self.posts == [key, second, third], "unexpected actual request count")
        row = self.history()[-1]
        require(row["kind"] == "intent" and row["input"]["operation_id"] == third, "no pending intent")
        full = self.log.read_bytes()
        self.log.write_bytes(prefix)
        self.denied_start()
        self.log.write_bytes(full)
        self.denied_start(GATEWAY_CADDY="", GATEWAY_LISTEN="", GATEWAY_SUPPLIER="",
                          GATEWAY_ACCOUNT="", GATEWAY_SECRET_FILE="", GATEWAY_CADDY_SHA256="",
                          DSTACK_SOCKET=str(self.home/"missing.sock"))
        require(self.log.read_bytes()==full, "unsigned restart changed protected log")
        self.mode = "ok"
        self.start()
        require(self.post(last)[0] == 403, "replay after crash")
        until = time.monotonic()+60
        while self.outstanding() and time.monotonic() < until:
            time.sleep(0.2)
        require(not self.outstanding() and self.lookups == 3, "automatic crash receipt lookup")
        print("Killed Office, refused older log, recovered via receipt only", flush=True)

        read = self.grant(None)
        def catalog():
            return request(self.manager, "/catalog", self.holder, approval=read)[0]
        require(catalog() == catalog() == 200 and self.reads == 2, "reusable catalog")
        self.propose({"kind":"gateway_revoke", "authorization_seq":read})
        require(catalog() == 403 and self.reads == 2, "withdrawn catalog")
        unused = self.grant(secrets.token_hex(32))
        self.parameters()
        require(self.post(unused)[0] == 403, "old grant after parameters changed")
        require(self.posts == [key,second,third] and self.lookups == 3, "unreconciled events")
        require(not self.errors, str(self.errors))
        # A receipt or denial envelope cannot conceal lost journal custody.
        (self.home / "checkpoint/head.json").unlink()
        require(self.post(unused)[0] == 502, "checkpoint loss reported a safe refusal")
        require(request(self.office, "/health", self.caller)[0] == 503, "poisoned writer still healthy")
        self.stop()
        raw = self.log.read_bytes()
        require(all(s.encode() not in raw for s in (self.caller,self.secret,self.holder,self.seed)),
                "sensitive test value in public record")
        rows = self.history()
        require(all(len(e["signatures"]) == 2 for e in rows), "missing signature")
        require(sum(e["action"] == "gateway receipt" for e in rows) == 2, "late receipt count")
        verify = Path(os.environ.get("VERIFY_BIN", BIN / "verify"))
        subprocess.run([verify, "-signatures", "-q", self.log], check=True)
        print("Verified", len(rows), "signed entries,", len(self.posts), "physical writes,",
              self.lookups, "receipt lookups,", self.reads, "catalog reads", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--withdraw", action="store_true", help="pause uploads across changes, requires release build")
    modes.add_argument("--manager", action="store_true", help="exercise Manager model tool dispatch")
    modes.add_argument("--lost-manager", action="store_true", help="drop the Manager write reply")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="og-test-") as temp:
        root = Path(temp)
        lab = Lab(root)
        with socketserver.UnixStreamServer(str(root/"d.sock"), Endpoint) as dstack, \
                http.server.ThreadingHTTPServer((HOST, 0), Endpoint) as supplier:
            lab.origin = f"http://{HOST}:{supplier.server_port}"
            for server in (dstack, supplier):
                server.lab = lab
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                if opts.withdraw:
                    lab.check_withdraw()
                elif opts.manager or opts.lost_manager:
                    lab.check_manager()
                else:
                    lab.check()
            finally:
                lab.release.set()
                lab.stop()
                supplier.shutdown()
                dstack.shutdown()
