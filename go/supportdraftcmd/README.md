# Offline support drafts

The Go companion checks private text and produces unsigned data. It has no inbox, mail transport, signing operation or model credentials. `--connected` is disabled. The current Rust core has no matching operation to verify and consume the one-call disclosure permit. An offline match cannot establish that a case is still assigned or that a model call was authorized.

## One opened case

Use a private directory for one case, mode 0700, with regular files mode 0600. Inputs must be UTF-8, each smaller than 65,536 bytes. Keep the directory and its outputs out of public logs and repositories. Run from the repository root.

- `go run ./cmd/support-draft DIR plan` reads an already opened `case.json` of schema `coeternal.assigned-case/v1` and a reviewed `facts.txt`, which can be empty. It reports the holder and SHA-256 digests of the brief and two intended messages. Only topic, facts and received text enter the fixed prompt. The model path admits general, return and vendor inquiries.
- `go run ./cmd/support-draft DIR review` checks an existing human or model `answer.json` against `case.json`. The unsigned answer must contain exactly `schema` set to `coeternal.correspondence-draft/v1`, the matching `case`, `brief`, `holder`, `task` and the individual reply in `text`. A human can also answer an order inquiry. The command prints a digest and confirms it performed no signing or sending.
- `go run ./cmd/support-draft DIR review-model MODEL` additionally takes the private `call.json` from an existing model call in the Office call format. It checks the expected model, request digest, planned messages and single completed answer. It never invokes a model. It creates `model-receipt.json` and `answer.json` exclusively. A halt file or either existing output blocks creation. If writing fails after the receipt, inspect the partial files privately. The pair is not atomic.

The call record is untrusted. Its digests and reported cost cannot establish provenance, actual billing or provider retention behavior. A reader still needs to check the facts, disclosure, and any commitments in the response. The filters can miss sensitive wording or reject harmless phrases.

## Private previews and remaining work

The [reply library](../internal/correspondence/reply.go) prepares a private preview using the recipient in an independently verified current case. The custodian supplies the sender, Message-ID, archived text and digest, and current holder, task and brief reference. Individual replies and three fixed help templates have separate checks. `Preview.Matches` compares the complete payload with a separately reviewed digest. The thread digest groups duplicates without reserving a send.

There is no Go implementation here of the authority journal, envelope authentication, encrypted brief issuance, signature verification, permit consumption, shipment notices, reservations, delivery or reconciliation. Those checks remain outside this component. No command in this directory approves a refund or a reply.

## Local checks

```sh
GOPROXY=off go test -race -count=1 ./go/internal/correspondence ./go/supportdraftcmd ./cmd/support-draft
GOPROXY=off go vet ./go/internal/correspondence ./go/supportdraftcmd ./cmd/support-draft
```

The synthetic tests check fixed canonical digests derived from the original Rust prompt and example JSON formats, individual and template behavior, withheld drafts, changed records, protected text and private file handling. They perform no provider calls.
