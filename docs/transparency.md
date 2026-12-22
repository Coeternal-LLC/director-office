# The record as a transparency log

The company record is already signed, chained and anchored, in a form of our own. This puts it in the form of the IETF's transparency architecture (SCITT, RFC 9943), so that tools we did not write can check it. Entries do not change. Everything here is added beside them.

Status: the library, the reader (`cmd/scitt`) and the office's `GET /statements/{seq}` are built. No log has been started, because who holds its key is undecided (below).

## Parts
- **Statement**: a writer's COSE signature over the SHA-256 of one entry file as it is stored (RFC 9052, RFC 9995). It names the writer (`iss`), the entry (`sub`, as `company/12`) and the file's path. The same entry and key always give the same statement, so the office makes them on request and stores none
- **Log**: a Merkle tree over statements, in the order they were registered (RFC 9162, as RFC 9942 uses it)
- **Head**: the log's signature over the tree's root at one size
- **Receipt**: a head, with the path from one statement to the root. All receipts at one size carry the same signature, so anyone with the public files can make the receipt of any entry. A receipt of growth shows that the log at one size is the start of the log at another
- **Transparent statement**: a statement with its receipt inside. About 830 bytes. Checking it needs the entry file, the writer's key and the log's key, and nothing else

## Files in the record repo
- `log/policy.json`: what the log admits, and its key. It is the first thing the log registers, as RFC 9943 requires
- `log/statements/000000.cose`, one per statement, in order
- `log/heads/000705.cose`, named by size

`tools/check_transparent.py` checks a transparent statement with separate code (Python, `cbor2`). `scitt check <record>` checks every statement under the policy and every head. `scitt receipt <record> company/12` writes a transparent statement.

## What we do differently from the plain RFCs
- **The size is signed.** RFC 9942 leaves the tree's size out of what a receipt signs, and a proof can pass under two sizes: the path to leaf 3 is as long in a tree of 5 as in one of 7. A head's `sub` is `head/<size>`, and our reader requires it to match. Other readers ignore it
- **One algorithm per statement.** SCITT statements carry one signature. Our entries carry two, Ed25519 and SLH-DSA. The statement signs the hash of the whole file, both signatures included, so the hash-based one is still there to fall back on. SLH-DSA has no COSE algorithm number yet (draft-ietf-cose-sphincs-plus)

## Office keys, in RATS terms (RFC 9334)
| RATS | Here |
|---|---|
| Attester | the office, inside the TEE |
| Evidence | the hardware quote in each startup entry. It commits to the office's keys |
| Endorsement | the hardware maker's certificates for the quote |
| Reference values | the software versions approved on chain (`compose_hash`), and the platform image (`os_image_hash`) |
| Verifier | whoever checks the quote against both. **Nobody does yet**: `cmd/verify` confirms that a quote commits to the keys and stops there |
| Attestation result | "this key is held inside a running copy of this version", which clause 10.1 of the charter asks for |
| Relying party | anyone reading the record, and the charter's own rules |

`scitt keys <record>` lists the office's keys with the evidence for each.

**The office's keys outlive its versions.** The platform derives them from the app's identity, not from the software. In the record so far, ten versions of the office signed with the same two keys. So a signature shows that some approved version of the office made an entry. It does not show which. The entry says which in `service.compose_hash`, on the office's own word.

## Undecided: who holds the log's key
RFC 9943 forbids using the log's key for anything else. The candidates:
- **the office**, under a key of its own derived for this. Nothing new to run. The office could then sign two different histories, and what stops it is the anchoring of heads on Base
- **someone else**: a second party's service, or a public log. Then the office alone cannot rewrite the record, and the log depends on that party
