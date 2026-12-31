package server

// A public chat with the Director (go/internal/office/chat.go). Off unless PUBLIC_CHAT=on.
//
// Settings:
//   PUBLIC_CHAT=on
//   PUBLIC_CHAT_PER_HOUR      default 60 turns an hour from everyone together
//   PUBLIC_CHAT_PER_IP_HOUR   default 15 turns an hour from one address
//
//	GET  /chat   a plain page to chat on
//	POST /chat   JSON {question, earlier: [{question, answer}]}; no token
//
// One turn at a time: a turn holds the office's lock while the Director answers, so a second
// asker gets 429 rather than queueing behind it.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
)

type chatLimiter struct {
	mu        sync.Mutex
	busy      bool
	all       []time.Time
	byIP      map[string][]time.Time
	perHour   int
	perIPHour int
}

func envInt(k string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(k)); err == nil && n > 0 {
		return n
	}
	return def
}

func recent(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < time.Hour {
			out = append(out, t)
		}
	}
	return out
}

// take reserves a turn, or says why not.
func (l *chatLimiter) take(ip string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.busy {
		return "the Director is answering someone else; try again in a minute"
	}
	l.all = recent(l.all, now)
	l.byIP[ip] = recent(l.byIP[ip], now)
	if len(l.all) >= l.perHour {
		return "the chat's hourly limit is reached; try again later"
	}
	if len(l.byIP[ip]) >= l.perIPHour {
		return "you have reached this hour's limit; try again later"
	}
	l.busy = true
	l.all = append(l.all, now)
	l.byIP[ip] = append(l.byIP[ip], now)
	return ""
}

func (l *chatLimiter) done() {
	l.mu.Lock()
	l.busy = false
	l.mu.Unlock()
}

func clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (s *server) chatRoutes(mux *http.ServeMux) {
	if os.Getenv("PUBLIC_CHAT") != "on" {
		return
	}
	l := &chatLimiter{byIP: map[string][]time.Time{}, perHour: envInt("PUBLIC_CHAT_PER_HOUR", 60),
		perIPHour: envInt("PUBLIC_CHAT_PER_IP_HOUR", 15)}
	mux.HandleFunc("GET /chat", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
		io.WriteString(w, chatPage)
	})
	mux.HandleFunc("POST /chat", func(w http.ResponseWriter, r *http.Request) {
		if s.startupErr != "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "the office is unavailable"})
			return
		}
		var body struct {
			Question string            `json:"question"`
			Earlier  []office.ChatTurn `json:"earlier"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "body must be {\"question\": string}"})
			return
		}
		q := strings.TrimSpace(body.Question)
		if q == "" || len([]rune(q)) > office.ChatMaxChars {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": "question must be 1 to " +
				strconv.Itoa(office.ChatMaxChars) + " characters"})
			return
		}
		if why := l.take(clientIP(r)); why != "" {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"detail": why})
			return
		}
		defer l.done()
		intent, result, err := s.office.Chat(q, body.Earlier)
		if err != nil {
			if err == office.ErrChatPrivate {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": office.ErrChatPrivate.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "chat unavailable"})
			return
		}
		out, _ := result["output"].(map[string]any)
		writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
			"outcome": result["outcome"], "answer": entry.Str(out["content"])})
	})
}

const chatPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Talk to the Coeternal Director</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafaf7}
h1{font-size:1.4rem;margin:0 0 .5rem}
.notice{background:#fff4d6;border:1px solid #e6c766;padding:.75rem 1rem;border-radius:6px;font-size:.95rem}
.turn{margin:1rem 0;padding:.75rem 1rem;border-radius:6px;white-space:pre-wrap}
.q{background:#e9eef7}.a{background:#fff;border:1px solid #ddd}.err{background:#fde8e8}
.meta{font-size:.8rem;color:#666;margin-top:.4rem}
textarea{width:100%;box-sizing:border-box;font:inherit;padding:.5rem;min-height:5rem}
button{font:inherit;padding:.4rem 1.2rem;margin-top:.5rem}
a{color:#2a5bd7}
</style></head><body>
<h1>Talk to the Coeternal Director</h1>
<p>The Director is the AI that oversees Coeternal's companies. It runs in an attested enclave and every call it makes is written to a signed public log.</p>
<p class="notice"><b>Everything you type here is published, permanently.</b> Your question and the Director's answer go into the public company log, which is signed, chained and anchored on a blockchain, and cannot be removed. Do not write anything private. The public record includes conversation history, model requests, responses and reasoning. Some messages are rejected by automatic privacy checks. Nothing said here decides or approves anything for the company. Answers can take up to a minute.</p>
<div id="log"></div>
<form id="f"><textarea id="q" maxlength="2000" placeholder="Ask the Director something"></textarea><br>
<button id="b" type="submit">Send</button></form>
<p class="meta">Full record: <a href="/entries/latest">latest entry</a> · <a href="/identity">office identity</a> · <a href="https://github.com/Coeternal-LLC/company-log">company log</a></p>
<script>
const log=document.getElementById('log'),f=document.getElementById('f'),q=document.getElementById('q'),b=document.getElementById('b');
const earlier=[];
function add(cls,text,meta){const d=document.createElement('div');d.className='turn '+cls;d.textContent=text;
 if(meta){const m=document.createElement('div');m.className='meta';m.textContent=meta;d.appendChild(m)}log.appendChild(d);d.scrollIntoView({block:'end'});return d}
f.addEventListener('submit',async e=>{e.preventDefault();const question=q.value.trim();if(!question)return;
 add('q',question);q.value='';b.disabled=true;const wait=add('a','The Director is thinking…');
 try{const r=await fetch('/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({question,earlier:earlier.slice(-6)})});
  const j=await r.json();wait.remove();
  if(!r.ok){add('err',j.detail||('error '+r.status))}
  else if(j.outcome!=='success'||!j.answer){add('err','The Director did not answer this time (log entry '+j.result_seq+').')}
  else{add('a',j.answer,'log entries '+j.intent_seq+' and '+j.result_seq);earlier.push({question,answer:j.answer})}
 }catch(err){wait.remove();add('err','Could not reach the office: '+err)}
 b.disabled=false;q.focus()});
</script></body></html>`
