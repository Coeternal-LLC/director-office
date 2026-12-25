# Office rules

Rules for the manager, written as sentences, set by the Director, and answered by code: may this act go ahead? Today they are asked and logged only. They stop nothing; the checks in code decide.

## How it works
- the rules are a paper of numbered sentences in the company's rules language, which is still to be named
- a compiler outside the office turns the paper into a check file: for each tool, questions about facts and amounts, each way ending in go or stop with the numbers of the sentences behind it
- the office never reads the language, only the check file (`internal/rules/check.go`)
- when the language gets its name, one line changes here: `Format` in `internal/rules/check.go`

## Setting them
- a Director decision (`POST /decide`, or the decide workflow) with `context.proposal`:
  - `kind: "office_rules"`
  - `paper`: the text of the rules, exactly as compiled
  - `check`: the check file, as an object
- only `DECISION: authorize` sets them; the latest authorized set replaces the earlier one entirely
- the office refuses a proposal before the Director is asked when the check file
  - names another paper (sha256), or has a sentence the paper does not
  - asks for a fact or amount the office cannot know, or gives one another meaning
- the Director sees, under `office_context.proposal.reading`:
  - what will be followed: the check file, printed
  - sentences that hold only some of the tools
  - tools that change things and have no rule
- not checked by the office: that the check file says what the paper says. Compile the paper again and compare

## At each manager tool call
- the office asks the rules about every call that changes something; reading is not asked about
- the answer goes into the call's intent, `input.rules_check`:
  - `rules_seq`: the decision that set the rules
  - `answer`: `go`, `stop`, `hold` (a fact is missing), `not covered` (no rule for this tool) or `error`
  - `because`: the sentences, or for `hold` what is missing
  - `facts`, `amounts`: what the office answered from
- the manager is not told, and the call goes on as it would have
- the audit's `rules against code` check compares the answers with what happened; a call that went through against the rules fails it

## What the office can know
- the list is `internal/rules/known.go`, each with the one sentence it stands for
- the manager loop answers for permitted tools and a replaced manager; a toolset answers for its own tools (`tools.KnowsFacts`)
- what nobody can vouch for is left out, so the answer is `hold`; a model's word is never a fact
- to add one: a line in `known.go`, and the code that finds it out in the toolset's `Facts`

## Starter rules
- `internal/rules/example`: nine sentences for `printify_create_product`, `create_certificate_product` and `set_shop_limit`, saying what code already enforces for them
- a test runs the certificate and limit rules against the real tools and expects the same answers

## Before they may stop anything
- a ban can miss an act it was meant for, and the compiler does not warn
  - "may not create a product if ..." leaves certificates free
  - name every act, or write "may not take an action"
  - the list of sentences that hold only some tools shows it
- a silent run on staging with no unexplained disagreement
- a decision on what `hold` does for each kind of act
