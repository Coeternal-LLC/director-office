package office

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Anchoring: every so often the office publishes the hash of an anchor record on Base, in a
// transaction from an account whose key is derived inside the TEE and named in the attestation.
// The record holds the company log head and the head commits of the other public logs. Anyone can
// recompute the record's hash from the anchor's intent entry and find it in the transaction's data,
// so the block's timestamp proves those heads existed by then, whatever later happens to the
// signature algorithms.
//
// Each anchor is an intent (the record, written before sending) and a result (the transaction and
// its receipt). Anchor entries are not themselves anchored; later entries chain over them.

const (
	AnchorSchema = "coeternal.anchor/v1"
	AnchorAction = entry.AnchorAction
	AnchorPrefix = entry.AnchorPrefix // transaction data is this prefix, then the 32-byte record hash
	AnchorDomain = "coeternal/company/anchor/v1"
)

type Anchorer struct {
	Account  *eth.Account
	RPC      *eth.RPC
	ChainID  uint64
	Heads    []string // GitHub repos whose main branch head is anchored, e.g. Coeternal-LLC/ledger
	GitHub   string   // API base, https://api.github.com
	Interval time.Duration
	HTTP     *http.Client

	publish sync.Mutex // serialize broadcasts without blocking unrelated evidence
	mu      sync.Mutex
	status  map[string]any
}

func ChainName(id uint64) string {
	switch id {
	case 8453:
		return "Base"
	case 84532:
		return "Base Sepolia"
	}
	return fmt.Sprintf("chain %d", id)
}

func explorer(id uint64) string {
	switch id {
	case 8453:
		return "https://basescan.org/tx/"
	case 84532:
		return "https://sepolia.basescan.org/tx/"
	}
	return ""
}

// Evidence is what the attestation records about the anchor account; it is bound into the quote.
func (a *Anchorer) Evidence() map[string]any {
	return map[string]any{"purpose": "anchor", "address": a.Account.Hex(), "public_key": a.Account.PublicKey(),
		"key_domain": AnchorDomain, "chain_id": a.ChainID}
}

func (a *Anchorer) setStatus(kv ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status == nil {
		a.status = map[string]any{}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		a.status[kv[i].(string)] = kv[i+1]
	}
	a.status["checked_at"] = entry.Now()
}

// Status is for /identity: address, chain, last result, and why the last check did nothing.
func (a *Anchorer) Status() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]any{"address": a.Account.Hex(), "chain": ChainName(a.ChainID), "chain_id": a.ChainID,
		"interval": a.Interval.String(), "rpc": hostOf(a.RPC.URL)}
	for k, v := range a.status {
		out[k] = v
	}
	return out
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Host
}

func (a *Anchorer) repoHead(repo string) map[string]any {
	out := map[string]any{"repo": repo, "ref": "main", "commit": nil}
	req, err := http.NewRequest("GET", a.GitHub+"/repos/"+repo+"/commits/main", nil)
	if err != nil {
		return out
	}
	req.Header.Set("Accept", "application/vnd.github.sha")
	req.Header.Set("User-Agent", "coeternal-director-office")
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	r, err := c.Do(req)
	if err != nil {
		out["error"] = "head request failed"
		return out
	}
	defer r.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(r.Body, 43))
	sha := strings.TrimSuffix(strings.TrimSuffix(string(buf), "\n"), "\r")
	if err != nil || r.StatusCode != http.StatusOK || len(sha) != 40 {
		return out
	}
	if _, err := hex.DecodeString(sha); err == nil {
		out["commit"] = strings.ToLower(sha)
	}
	return out
}

func (a *Anchorer) heads() ([]any, string) {
	var heads []any
	for _, repo := range a.Heads {
		h := a.repoHead(repo)
		if h["commit"] == nil {
			why := "incomplete repository head for " + repo
			a.setStatus("last_check", why)
			return nil, why
		}
		heads = append(heads, h)
	}
	return heads, ""
}

func txHash(value any) bool {
	h := entry.Str(value)
	if len(h) != 66 || !strings.HasPrefix(h, "0x") {
		return false
	}
	_, err := hex.DecodeString(h[2:])
	return err == nil
}

// A reported submission error does not establish a revert. A receipt
// must match the locally computed hash and the original record.
func confirmedAnchor(intent, result entry.Entry) bool {
	out, _ := result["output"].(map[string]any)
	ev, _ := intent["evidence"].(map[string]any)
	return result["kind"] == "result" && result["action"] == AnchorAction && txHash(out["tx_hash"]) &&
		(ev["tx_hash"] == nil || ev["tx_hash"] == out["tx_hash"]) && txHash(out["block_hash"]) &&
		out["data"] == eth.Hex([]byte(AnchorPrefix))+entry.Str(intent["reference"]) &&
		(result["outcome"] == "success" && out["status"] == "0x1" || result["outcome"] == "failure" && out["status"] == "0x0")
}

// Include ambiguous legacy failures. Older results carry the transaction
// hash only after dispatch. A missing hash requires independent recovery.
func pendingAnchor(all []entry.Entry) (entry.Entry, entry.Entry) {
	latest := map[int]entry.Entry{}
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["action"] != AnchorAction {
			continue
		}
		if e["kind"] == "result" {
			r, _ := e["refers_to"].(map[string]any)
			if s, ok := entry.Int(r["seq"]); ok && s < i && latest[s] == nil {
				latest[s] = e
			}
		} else if e["kind"] == "intent" && !confirmedAnchor(e, latest[i]) {
			return e, latest[i]
		}
	}
	return nil, nil
}

// lastAnchor returns the most recent anchor intent whose result succeeded, and that result.
func lastAnchor(all []entry.Entry) (intent, result entry.Entry) {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "result" || e["action"] != AnchorAction || e["outcome"] != "success" {
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		if s, ok := entry.Int(ref["seq"]); ok && s < i && all[s]["action"] == AnchorAction && confirmedAnchor(all[s], e) {
			return all[s], e
		}
	}
	return nil, nil
}

// latestOwnHead is the newest entry that is not part of an anchor.
func latestOwnHead(all []entry.Entry) entry.Entry {
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["action"] != AnchorAction {
			return all[i]
		}
	}
	return nil
}

func sameHeads(a, b map[string]any) bool {
	strip := func(m map[string]any) []byte {
		heads, _ := m["heads"].([]any)
		var hs []any
		for _, h := range heads {
			hm, _ := h.(map[string]any)
			hs = append(hs, []any{hm["repo"], hm["commit"]})
		}
		bs, _ := jcs.Marshal(map[string]any{"company_log": m["company_log"], "heads": hs, "chain_id": m["chain_id"]})
		return bs
	}
	return string(strip(a)) == string(strip(b))
}

// Anchor publishes the current heads if they changed since the last successful anchor and, unless
// force is set, at least Interval has passed. It returns the entries it wrote (none when it
// skipped) and a short reason when it skipped.
func (o *Office) Anchor(force bool) (intent, result entry.Entry, skipped string, err error) {
	a := o.Anchorer
	if a == nil {
		return nil, nil, "anchoring is off", nil
	}
	a.publish.Lock()
	defer a.publish.Unlock()

	all, err := o.Store.CheckedAll()
	if err != nil {
		return nil, nil, "", err
	}
	head := latestOwnHead(all)
	if head == nil {
		return nil, nil, "log is empty", nil
	}
	if pending, prev := pendingAnchor(all); pending != nil {
		return o.reconcileAnchor(pending, prev)
	}
	prevIntent, prevResult := lastAnchor(all)
	if !force && prevResult != nil {
		if t, err := time.Parse("2006-01-02T15:04:05.000-07:00", entry.Str(prevResult["time"])); err == nil &&
			time.Since(t) < a.Interval {
			return nil, nil, "anchored less than " + a.Interval.String() + " ago", nil
		}
	}
	seq, _ := entry.Int(head["seq"])
	record := map[string]any{"schema": AnchorSchema, "chain_id": a.ChainID,
		"company_log": map[string]any{"seq": seq, "entry_sha256": head["entry_sha256"]}}
	heads, why := a.heads()
	if why != "" {
		return nil, nil, why, nil
	}
	record["heads"] = heads
	plainRec, err := jcs.Plain(record)
	if err != nil {
		return nil, nil, "", err
	}
	record = plainRec.(map[string]any)
	if prevIntent != nil {
		if in, ok := prevIntent["input"].(map[string]any); ok && sameHeads(in, record) {
			a.setStatus("last_check", "nothing new to anchor")
			return nil, nil, "nothing new since the last anchor", nil
		}
	}
	canon, err := jcs.Marshal(record)
	if err != nil {
		return nil, nil, "", err
	}
	digest := sha256.Sum256(canon)
	data := append([]byte(AnchorPrefix), digest[:]...)

	// Prepare the transaction before writing anything, so an unfunded or unreachable account does
	// not fill the log with failures.
	tx, why := a.prepare(data)
	if tx == nil {
		a.setStatus("last_check", why)
		return nil, nil, why, nil
	}

	// The transaction commits to the input. Store its identity alongside
	// that input in the signed intent to avoid a circular reference.
	raw, hash, err := a.Account.Sign(tx)
	if err != nil {
		return nil, nil, "", err
	}
	h := eth.Hex(hash)
	ev := map[string]any{"chain_id": tx.ChainID, "from": a.Account.Hex(), "to": eth.ChecksumAddress(tx.To),
		"nonce": tx.Nonce, "data": eth.Hex(tx.Data), "tx_hash": h, "explorer": explorer(tx.ChainID) + h}
	o.mu.Lock()
	intent, err = o.appendEntry(map[string]any{"operation": "publish", "action": AnchorAction, "role": "service", "system": ChainName(a.ChainID),
		"via": hostOf(a.RPC.URL), "kind": "intent", "outcome": "pending", "input": record, "reference": hex.EncodeToString(digest[:]), "evidence": ev})
	o.mu.Unlock()
	if err != nil {
		return nil, nil, "", err
	}
	committed, _ := intent["evidence"].(map[string]any)
	if committed["tx_hash"] != h || committed["nonce"] != float64(tx.Nonce) || intent["reference"] != hex.EncodeToString(digest[:]) {
		return intent, nil, "", fmt.Errorf("anchor identity changed before broadcast")
	}
	out := maps.Clone(committed)
	outcome := a.send(raw, out)
	result, err = o.finishAnchor(intent, out, outcome, "completes")
	return intent, result, "", err
}

func (o *Office) finishAnchor(intent entry.Entry, out map[string]any, outcome, relation string) (entry.Entry, error) {
	a := o.Anchorer
	var amount any
	if f, ok := out["fee_eth"].(string); ok {
		amount = f + " ETH"
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	result, err := o.appendEntry(map[string]any{"operation": "publish", "action": AnchorAction, "role": "service", "system": intent["system"],
		"via": hostOf(a.RPC.URL), "kind": "result", "outcome": outcome, "refers_to": map[string]any{"seq": intent["seq"], "relation": relation},
		"reference": out["tx_hash"], "amount": amount, "output": out})
	if err == nil {
		a.setStatus("last_check", "anchor "+outcome, "last_anchor", map[string]any{"seq": result["seq"], "outcome": outcome, "tx_hash": out["tx_hash"]})
	}
	return result, err
}

// A subsequent check only looks up the original transaction. Even force
// cannot prepare another nonce while a previous effect is uncertain.
func (o *Office) reconcileAnchor(intent, prior entry.Entry) (entry.Entry, entry.Entry, string, error) {
	a := o.Anchorer
	ev, _ := intent["evidence"].(map[string]any)
	if ev["tx_hash"] == nil {
		ev, _ = prior["output"].(map[string]any)
	}
	out := maps.Clone(ev)
	why := "awaiting confirmation of earlier anchor"
	if !txHash(out["tx_hash"]) || out["chain_id"] != float64(a.ChainID) || out["from"] != a.Account.Hex() ||
		out["data"] != eth.Hex([]byte(AnchorPrefix))+entry.Str(intent["reference"]) {
		return nil, nil, "earlier anchor requires independent reconciliation", nil
	}
	chain, err := a.RPC.ChainID()
	if err != nil || !chain.IsUint64() || chain.Uint64() != a.ChainID {
		return nil, nil, why, nil
	}
	outcome := a.receipt(out)
	if outcome == "" || outcome == "unknown" {
		a.setStatus("last_check", why)
		return nil, nil, why, nil
	}
	delete(out, "error")
	relation := "completes"
	if prior != nil {
		relation = "follows"
	}
	result, err := o.finishAnchor(intent, out, outcome, relation)
	return intent, result, "", err
}

func (a *Anchorer) prepare(data []byte) (*eth.Tx, string) {
	id, err := a.RPC.ChainID()
	if err != nil {
		return nil, "RPC unreachable"
	}
	if !id.IsUint64() || id.Uint64() != a.ChainID {
		return nil, fmt.Sprintf("RPC is on chain %s, want %d", id, a.ChainID)
	}
	from := a.Account.Address
	gas, err := a.RPC.EstimateGas(from, from, data)
	if err != nil {
		return nil, "cannot estimate gas"
	}
	gas = gas + gas/5
	base, err := a.RPC.BaseFee()
	if err != nil {
		return nil, "cannot read base fee"
	}
	tip, err := a.RPC.PriorityFee()
	if err != nil || tip.Sign() == 0 {
		tip = big.NewInt(1_000_000) // 0.001 gwei
	}
	maxFee := new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip)
	bal, err := a.RPC.Balance(from)
	if err != nil {
		return nil, "cannot read balance"
	}
	a.setStatus("balance_eth", eth.FormatEther(bal))
	// Leave room for the L1 data fee Base adds on top of gas: require three times the gas cost.
	need := new(big.Int).Mul(new(big.Int).Mul(maxFee, new(big.Int).SetUint64(gas)), big.NewInt(3))
	if bal.Cmp(need) < 0 {
		return nil, fmt.Sprintf("unfunded: balance %s ETH, need about %s ETH; send ETH on %s to %s",
			eth.FormatEther(bal), eth.FormatEther(need), ChainName(a.ChainID), a.Account.Hex())
	}
	nonce, err := a.RPC.PendingNonce(from)
	if err != nil {
		return nil, "cannot read nonce"
	}
	return &eth.Tx{ChainID: a.ChainID, Nonce: nonce, MaxPriorityFeePerGas: tip, MaxFeePerGas: maxFee, Gas: gas,
		To: from, Value: new(big.Int), Data: data}, ""
}

// The signed intent is durable before the only broadcast attempt.
func (a *Anchorer) send(raw []byte, out map[string]any) string {
	if got, err := a.RPC.SendRaw(raw); err != nil || got != out["tx_hash"] {
		out["error"] = "broadcast outcome unconfirmed"
		return "unknown"
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if outcome := a.receipt(out); outcome != "" {
			return outcome
		}
		time.Sleep(2 * time.Second)
	}
	out["error"] = "not in a block after two minutes. It may still land"
	return "unknown"
}

// An empty status means pending. An inconsistent receipt must never be
// interpreted as a confirmed revert permitting another transaction.
func (a *Anchorer) receipt(out map[string]any) string {
	h := entry.Str(out["tx_hash"])
	r, err := a.RPC.Receipt(h)
	if err != nil || r == nil {
		return ""
	}
	if r.TransactionHash != h || !txHash(r.BlockHash) || r.BlockNumber == "" || (r.Status != "0x0" && r.Status != "0x1") {
		return "unknown"
	}
	fee := r.Fee()
	out["block_number"], out["block_hash"], out["status"] = r.BlockNumber, r.BlockHash, r.Status
	out["fee_wei"], out["fee_eth"] = fee.String(), eth.FormatEther(fee)
	if r.Status == "0x1" {
		return "success"
	}
	return "failure"
}

// AnchorData is the transaction data an anchor of this record carries.
func AnchorData(record any) (string, error) {
	h, err := jcs.Hash(record)
	if err != nil {
		return "", err
	}
	return eth.Hex([]byte(AnchorPrefix)) + h, nil
}

// HeadsAction marks the office's own record of the repo heads it has seen.
const HeadsAction = "repo heads seen"

// HeadsInterval is the least time between two heads-seen entries. Each one changes the company
// log, and so the record repo once mirrored, so recording on every change would never stop.
var HeadsInterval = time.Hour

// RecordHeads writes an attestation naming the main-branch head of each repo in Heads, when any
// changed since the last such entry and HeadsInterval has passed. It needs no funds: the office
// records what it saw even while anchors cannot be sent, and the next anchor covers the entry.
// It returns the entry written, or why none was.
func (o *Office) RecordHeads() (entry.Entry, string, error) {
	a := o.Anchorer
	if a == nil || len(a.Heads) == 0 {
		return nil, "no repos to watch", nil
	}
	recent := func(all []entry.Entry) (entry.Entry, string) {
		for i := len(all) - 1; i >= 0; i-- {
			if all[i]["action"] != HeadsAction {
				continue
			}
			if t, err := time.Parse(time.RFC3339, entry.Str(all[i]["time"])); err == nil && time.Since(t) < HeadsInterval {
				return nil, "heads recorded less than " + HeadsInterval.String() + " ago"
			}
			return all[i], ""
		}
		return nil, ""
	}
	all, err := o.Store.CheckedAll()
	if err != nil {
		return nil, "", err
	}
	if _, why := recent(all); why != "" {
		return nil, why, nil
	}
	heads, why := a.heads()
	if why != "" {
		return nil, why, nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	all, err = o.Store.CheckedAll()
	if err != nil {
		return nil, "", err
	}
	if prev, why := recent(all); why != "" {
		return nil, why, nil
	} else if prev != nil {
		ev, _ := prev["evidence"].(map[string]any)
		if sameHeads(map[string]any{"heads": ev["heads"]}, map[string]any{"heads": plainList(heads)}) {
			return nil, "heads unchanged", nil
		}
	}
	e, err := o.appendEntry(map[string]any{"kind": "attestation", "operation": "attest", "action": HeadsAction,
		"role": "service", "system": "GitHub", "via": hostOf(a.GitHub), "outcome": "success",
		"evidence": map[string]any{"heads": heads}})
	return e, "", err
}

func plainList(v []any) any {
	p, _ := jcs.Plain(v)
	return p
}
