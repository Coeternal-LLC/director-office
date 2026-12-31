package office

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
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

	mu     sync.Mutex
	status map[string]any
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
	req, _ := http.NewRequest("GET", a.GitHub+"/repos/"+repo+"/commits/main", nil)
	req.Header.Set("Accept", "application/vnd.github.sha")
	req.Header.Set("User-Agent", "coeternal-director-office")
	c := a.HTTP
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	r, err := c.Do(req)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer r.Body.Close()
	var buf [128]byte
	n, _ := r.Body.Read(buf[:])
	sha := string(buf[:n])
	if r.StatusCode != 200 || len(sha) != 40 {
		out["error"] = fmt.Sprintf("HTTP %d", r.StatusCode)
		return out
	}
	out["commit"] = sha
	return out
}

// lastAnchor returns the most recent anchor intent whose result succeeded, and that result.
func lastAnchor(all []entry.Entry) (intent, result entry.Entry) {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "result" || e["action"] != AnchorAction || e["outcome"] != "success" {
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		if s, ok := entry.Int(ref["seq"]); ok && s < len(all) {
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
	o.mu.Lock()
	defer o.mu.Unlock()

	all := o.Store.All()
	head := latestOwnHead(all)
	if head == nil {
		return nil, nil, "log is empty", nil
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
	var heads []any
	for _, repo := range a.Heads {
		heads = append(heads, a.repoHead(repo))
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

	common := map[string]any{"operation": "publish", "action": AnchorAction, "role": "service",
		"system": ChainName(a.ChainID), "via": hostOf(a.RPC.URL)}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	intent, err = o.appendEntry(with(map[string]any{"kind": "intent", "outcome": "pending", "input": record,
		"reference": hex.EncodeToString(digest[:])}))
	if err != nil {
		return nil, nil, "", err
	}
	out, outcome := a.send(tx)
	iseq, _ := entry.Int(intent["seq"])
	var amount any
	if f, ok := out["fee_eth"].(string); ok {
		amount = f + " ETH"
	}
	result, err = o.appendEntry(with(map[string]any{"kind": "result", "outcome": outcome,
		"refers_to": map[string]any{"seq": iseq, "relation": "completes"}, "reference": out["tx_hash"],
		"amount": amount, "output": out}))
	if err == nil {
		a.setStatus("last_check", "anchored", "last_anchor", map[string]any{"seq": result["seq"],
			"outcome": outcome, "tx_hash": out["tx_hash"]})
	}
	return intent, result, "", err
}

func (a *Anchorer) prepare(data []byte) (*eth.Tx, string) {
	id, err := a.RPC.ChainID()
	if err != nil {
		return nil, "RPC unreachable: " + err.Error()
	}
	if id.Uint64() != a.ChainID {
		return nil, fmt.Sprintf("RPC is on chain %s, want %d", id, a.ChainID)
	}
	from := a.Account.Address
	gas, err := a.RPC.EstimateGas(from, from, data)
	if err != nil {
		return nil, "cannot estimate gas: " + err.Error()
	}
	gas = gas + gas/5
	base, err := a.RPC.BaseFee()
	if err != nil {
		return nil, "cannot read base fee: " + err.Error()
	}
	tip, err := a.RPC.PriorityFee()
	if err != nil || tip.Sign() == 0 {
		tip = big.NewInt(1_000_000) // 0.001 gwei
	}
	maxFee := new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip)
	bal, err := a.RPC.Balance(from)
	if err != nil {
		return nil, "cannot read balance: " + err.Error()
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
		return nil, "cannot read nonce: " + err.Error()
	}
	return &eth.Tx{ChainID: a.ChainID, Nonce: nonce, MaxPriorityFeePerGas: tip, MaxFeePerGas: maxFee, Gas: gas,
		To: from, Value: new(big.Int), Data: data}, ""
}

// send signs and broadcasts tx and waits up to two minutes for its receipt.
func (a *Anchorer) send(tx *eth.Tx) (map[string]any, string) {
	raw, hash, err := a.Account.Sign(tx)
	out := map[string]any{"chain_id": tx.ChainID, "from": a.Account.Hex(), "to": eth.ChecksumAddress(tx.To),
		"nonce": tx.Nonce, "data": eth.Hex(tx.Data), "tx_hash": nil}
	if err != nil {
		out["error"] = err.Error()
		return out, "failure"
	}
	h := eth.Hex(hash)
	out["tx_hash"], out["explorer"] = h, explorer(tx.ChainID)+h
	if got, err := a.RPC.SendRaw(raw); err != nil {
		out["error"] = err.Error()
		return out, "failure"
	} else if got != h {
		out["rpc_tx_hash"] = got // keep both; the hash we computed is the one that counts
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		r, err := a.RPC.Receipt(h)
		if err == nil && r != nil {
			fee := r.Fee()
			out["block_number"], out["block_hash"], out["status"] = r.BlockNumber, r.BlockHash, r.Status
			out["fee_wei"], out["fee_eth"] = fee.String(), eth.FormatEther(fee)
			if r.Status == "0x1" {
				return out, "success"
			}
			return out, "failure"
		}
		time.Sleep(2 * time.Second)
	}
	out["error"] = "not in a block after two minutes; it may still land"
	return out, "unknown"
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
	var heads []any
	for _, repo := range a.Heads {
		heads = append(heads, a.repoHead(repo))
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	all := o.Store.All()
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["action"] != HeadsAction {
			continue
		}
		if t, err := time.Parse("2006-01-02T15:04:05.000-07:00", entry.Str(all[i]["time"])); err == nil &&
			time.Since(t) < HeadsInterval {
			return nil, "heads recorded less than " + HeadsInterval.String() + " ago", nil
		}
		ev, _ := all[i]["evidence"].(map[string]any)
		if sameHeads(map[string]any{"heads": ev["heads"]}, map[string]any{"heads": plainList(heads)}) {
			return nil, "heads unchanged", nil
		}
		break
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
