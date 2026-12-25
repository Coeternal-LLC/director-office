package rules

// What the office can know, in the sentences the rules are written in. Rules may ask only for what is listed
// here, in these words: a check file that uses a name for something else is refused (Read), so nobody can
// change what "approved" means by proposing another file.
//
// Where each comes from:
//   - tool_permitted, manager_replaced: the manager loop (internal/office/rules.go), from the operating
//     parameters and the board reviews in the log
//   - the others: the toolset whose tool is being called (tools.KnowsFacts), from the log, the operating
//     parameters and the call's own terms
//
// What nobody can vouch for is left out, and the answer is then hold. A model's word is never a fact.

// Facts are sentences that are so or not so.
var Facts = map[string]string{
	"tool_permitted":   "The operating parameters permit the tool.",
	"manager_replaced": "The Director has replaced the manager.",
	"approved":         "The Director has authorized the proposal.",
	"approval_used":    "The proposal has been used.",
	"terms_match":      "The sale complies with the terms of the proposal.",
}

// Amount is a number the office can know: a sentence with 1 in its place, and what it is counted in.
type Amount struct{ Says, Unit string }

var Amounts = map[string]Amount{
	"price":         {"The price of the sale is $1.", "cents"},
	"max_price":     {"The highest price that the Director has set is $1.", "cents"},
	"new_limit":     {"The new limit is $1.", "cents"},
	"highest_limit": {"The highest limit that the Director has set is $1.", "cents"},
}
