# The company record

One public record of everything done on or by the company, in one git repo (`Coeternal-LLC/company-log`) outside the CVM. Nothing canonical lives only inside the CVM.

It holds two kinds of file:
- entries: signed, public-safe from the start. Anything private is withheld in the entry itself (`{"withheld": "private", "commitment": ...}`, or `request_body_public` beside `request_sha256`), so redaction never changes a signed entry
- private files: what entries withhold (customer details, previously withheld model requests, the originals of imported rows), each encrypted to the people who may read the private record: Rachel and the kill switch key holders. Encrypted with post-quantum hybrid keys; each file names its own recipients, so a change of readers applies to files written after it

Model requests, answers and reasoning are public by default. The Manager receives the same withheld markers as the public record for private tool values. Only the encrypted tool record contains their originals. Public chat screens questions, browser-supplied history and model responses for common personal data patterns. These checks cannot recognize all private information.

Anyone can copy and check the whole record; only the recipients can read the private files. The TEE's own secret keys never enter either kind of file.

## Writers
Each entry has one writer, told apart by signature, not by file.
- `company`: the office. Entries signed inside the TEE, by the keys its attestation entries name (seq 0 onward)
- `operator/<name>`: a person outside the company, or an agent working for them. Entries signed by that operator's keys in the operator registry (below)

Each writer keeps its own hash chain: its own `seq` from 0 and `prev_entry_sha256`. Chains do not link to each other; entries from different writers interleave by `time`.

How entries reach the repo:
- company: the office writes, signs and holds its entries; the mirror pulls them from `/entries` and commits them. No deploy key in the TEE
- operators: commit their own signed entries straight to the repo, so they can log while the office is down

## Types
- `company act`: anything the office does or attests to
- `operator act`: an operator's action, logged at the time
- `operator report`: an operator's action logged after the fact; `time_quality` says how well its time is known (`exact`, `minute`, `estimated`)

## Company entries
Schema `coeternal.company.entry/v1`, as in the [README](../README.md#company-log-v1). Every such entry is a `company act` by writer `company`.

## Operator entries
Schema `coeternal.operator.entry/v2`. Same fields and meanings as operator log v1, with:
- `entry_sha256`: sha256 over the RFC 8785 canonical JSON of every field except `entry_sha256` and `signatures` (v1 used Python's sorted keys and compact separators, which differ from RFC 8785 for some numbers and strings)
- `writer`: `operator/<name>`, name in lowercase letters, digits and dashes; `operator` holds the same name
- `type`: `operator act` or `operator report`
- `refers_to`: `{writer, seq, relation}`; `writer` may name another writer, so a report can correct or complete a company entry. Without `writer`, the same writer. Relations: `corrects`, `abandons`, `supersedes`, `completes`, `reverts`, and `follows`, a plain link that says nothing about the earlier entry (this continues that)
- `evidence`: `null`, or an object for registry changes and attestations (below)
- `imported`: `null`, or where an imported entry came from: `{from, original_seq, original_sha256}`, plus `edited: true` when a reviewer changed its public text (the original stays where it came from)
- signed with `ssh-ed25519` (SSH signature, namespace `coeternal-operator`) and `slh-dsa-sha2-128s` (context `coeternal-operator`), over the `entry_sha256` hex string

Fields: `schema`, `writer`, `seq`, `prev_entry_sha256`, `type`, `time`, `time_quality`, `recorded_at`, `kind`, `operation`, `action`, `operator`, `agent`, `system`, `via`, `amount`, `outcome`, `basis`, `refers_to`, `reference`, `source`, `source_id`, `evidence`, `imported`, `entry_sha256`, `signatures`.

## Operator registry
Kept in the record itself, as operator entries with `system` `operator registry` and `evidence.registry`:
- `{"change": "add", "operator": <name>, "keys": [{alg, public_key}, ...]}`: adds keys
- `{"change": "rotate", ...}`: replaces that operator's keys with `keys`
- `{"change": "revoke", "operator": <name>, "keys": [...]}`: removes the listed keys, or all of them when `keys` is empty

A key is valid for an operator's entries recorded from its registry entry's `recorded_at` until revoked. The first registry entry in the record signs itself with the keys it adds; every later one must be signed by an operator already active. A signed operator entry needs a valid signature for every algorithm its operator has an active key for.

## Unsigned entries
Only imported entries may be unsigned. An operator covers them with a signed attestation in the same chain: `kind` `attestation`, `evidence.covers` `{seq, entry_sha256}`, naming an earlier entry in that chain. It covers every unsigned imported entry up to that seq. Reconstructed history is vouched for by a signature made now, never signed backdated.

## Repo layout
- `record.json`: `{"schema": "coeternal.record/v1"}`, which marks a directory as a record for `cmd/verify`
- `entries/YYYY/MM/DD/<HHMMSS>-<writer>-<seq>-<hash12>.json`: one entry per file, by its `time` in UTC; writer with `/` as `-`
- `private/<writer>/<seq>.age`: the private file for that entry, if it has one (format in a later change)

## Checking
```
go run github.com/Coeternal-LLC/director-office/cmd/verify@latest -signatures <record repo dir>
```
- each supplied writer prefix is contiguous and its hashes check out
- company entries are signed by keys the company's own attestations name
- operator entries are signed by keys the registry names for that operator at the time
- every unsigned entry is imported and covered by a later signed attestation
- every `refers_to` points at an entry that exists

A valid prefix may still omit later entries. Compare the end of each writer’s chain to a separately witnessed head for the cutoff. Verify the first operator registry entry against a trusted SHA-256 value obtained outside this copy of the record.

```sh
go run ./cmd/verify -signatures -operator-root "$REGISTRY_SHA256" "$RECORD"
go run ./cmd/verify -signatures -operator-root "$REGISTRY_SHA256" -certificates "$CHARTER" "$RECORD"
```

Certificate checking requires a clean, trusted charter checkout at the revision named in the record, with trusted Lean dependencies and toolchain. A different revision, no adoption, a missing root or an invalid signature check fails. The checker reconstructs the statement from local definitions and compares the recorded source as data. See [the implementation](../go/verifycmd/certificates.go).

## Importing history
```
go run ./cmd/record-import -out <record dir> -company <company-log clone> -operator-log <operator-log/entries.jsonl>
```
- company log entries are copied unchanged, byte for byte the mirror's files
- operator log v1 entries become unsigned `operator report`s in that operator's chain, re-hashed with RFC 8785, `imported` naming their original seq and hash; `refers_to` renumbered into the new chain
- the sources are only read; nothing is written unless the whole record passes its check; running it again adds only new company entries
- the Drive Sheet's rows after operator log seq 68 continue the same operator's chain (below)

### The Drive Sheet
```
go run ./cmd/record-import -out <record dir> -operator-log <entries.jsonl> \
    -sheet <Log tab.csv> -sheet-review <review.csv> -sheet-through <last seq>
```
- it runs again for each later batch of rows, with `-sheet-from` set to the seq after the last batch's `-sheet-through`; the operator then signs a new `cover`
- the review CSV is `Seq, Call, Action, Kind, Operation`; Call is `Attest`, `Edit, then attest` or `Leave out`, and a non-empty Action, Kind or Operation replaces the row's own
- rows a person reviewed come in only as reviewed; rows not in the review were recorded by a machine (GitHub, Phala, Cloudflare, the chain, the office) and come in as they are
- `Leave out` rows are not imported; a reference to one is dropped. Outside events (what a state office or a card processor did) are left out here: they belong in observations, not an operator's chain
- verbs outside the vocabulary map to the nearest: send → share, submit → publish, start → create, activate → configure, call and confirm → read
- `Refers to` cells keep their relation when they name one (corrects, abandons, supersedes, reverts, completes); "refers to", "amends" and "confirms" become `follows`; only the first seq named is kept
- `second` time quality becomes `exact`; `imported.original_sha256` is null, since Sheet rows were never hashed
- edited rows' originals stay in the Sheet, which is private

## Operator tools
`cmd/record-op` writes an operator's own entries and never sees a private key:
- `add-key`: a registry entry adding your SSH key (`ssh-keygen -t ed25519 -f ~/.ssh/coeternal_operator`)
- `cover`: an attestation vouching for your chain so far, which covers its imported entries
- `attach`: adds the signature you made with `ssh-keygen -Y sign -n coeternal-operator`, after checking it
- `attest-instrument`: an attestation that an instrument was executed, pointing at the entry that
  records its signing; `-instrument` is `holding-current-agreement`, `operating-current-agreement` or
  `administrative-agent-agreement`
- `sign-source`: a decision adopting a document for an entity, in a capacity the charter recognizes
  (`-as holding`, `operating` or `administrative-agent`). It names the committed source and the SHA-256
  of each listed file, and refuses a checkout with uncommitted changes. It writes nothing unless the Lean
  kernel, run in that checkout, accepts a certificate that the operator may sign in that capacity now:
  the charter's designation schedule names the operator as the Founding Member, the key is registered to
  the operator, and the signed attestations show the agreements that power rests on (charter 11.3, 1.1,
  9.1). The certificate's Lean text and hash go in the entry's `evidence.adoption.certificate`

Every command takes `-entity` (word, creator, spirit, trust; comma separated) and `-capacity` (the
role the act was done in, such as "sole member" or "manager"), written to the entry's `entity` and
`capacity` fields.

Each command prints the exact signing command to run.

## Entity and capacity
Operator entries may carry two optional fields, absent from entries sealed before they existed:
- `entity`: the companies or the trust an act was done for, a list of `word`, `creator`, `spirit`,
  `trust`; null when the act was for none of them
- `capacity`: the role the act was done in, as the person acting would state it ("sole member",
  "manager", "authorized person", "trustee"); null when not recorded

The Sheet's Log tab carries them as its last two columns, Entity and Capacity; an Entity cell may
name several ("Word; Creator") and accepts full names ("Coeternal Spirit LLC").
