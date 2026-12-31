package tools

import (
	"fmt"

	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"strings"
	"testing"
)

type fake struct {
	name  string
	specs []Spec
}

func (f fake) Name() string             { return f.name }
func (f fake) System() string           { return "fake" }
func (f fake) Host() string             { return "fake.test" }
func (f fake) Notes() string            { return "" }
func (f fake) Specs() []Spec            { return f.specs }
func (f fake) Run(Call) (Result, error) { return Result{}, nil }

func reset(t *testing.T) {
	mu.Lock()
	saved := registry
	registry = map[string]Factory{}
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); registry = saved; mu.Unlock() })
}

func TestBuildOnOffAndDuplicates(t *testing.T) {
	reset(t)
	Register("a", func(env Env) (Toolset, string, error) {
		if env("A_KEY") == "" {
			return nil, "A_KEY is not set", nil
		}
		return fake{"a", []Spec{{Name: "x", Operation: "read"}}}, "", nil
	})
	Register("b", func(Env) (Toolset, string, error) { return fake{"b", []Spec{{Name: "y", Operation: "read"}}}, "", nil })
	on, off, err := Build(func(string) string { return "" })
	if err != nil || len(on) != 1 || on[0].Name() != "b" || off["a"] != "A_KEY is not set" {
		t.Fatalf("on %v off %v err %v", on, off, err)
	}
	Register("c", func(Env) (Toolset, string, error) { return fake{"c", []Spec{{Name: "y", Operation: "read"}}}, "", nil })
	if _, _, err := Build(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), `"y"`) {
		t.Fatalf("duplicate tool name not caught: %v", err)
	}
}

func TestRegisterTwicePanics(t *testing.T) {
	reset(t)
	Register("a", nil)
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	Register("a", nil)
}

func TestWithhold(t *testing.T) {
	in := map[string]any{"id": "o1", "items": []any{map[string]any{"to": Private{Value: "Ada"}}},
		"email": &Private{Value: "ada@example.com"}}
	pub, full := Withhold(in)
	p := pub.(map[string]any)
	if p["id"] != "o1" || p["email"].(map[string]any)["withheld"] != "private" ||
		p["items"].([]any)[0].(map[string]any)["to"].(map[string]any)["withheld"] != "private" {
		t.Fatalf("public %v", pub)
	}
	f := full.(map[string]any)
	if f["email"] != "ada@example.com" || f["items"].([]any)[0].(map[string]any)["to"] != "Ada" {
		t.Fatalf("full %v", full)
	}
}

func TestSchemaAndArgs(t *testing.T) {
	s := Spec{Name: "n", Description: "d"}.Schema()
	params := s["function"].(map[string]any)["parameters"].(map[string]any)
	if params["additionalProperties"] != false || params["required"] == nil {
		t.Fatalf("schema %v", s)
	}
	if n, ok := Int(map[string]any{"k": 3.0}, "k"); !ok || n != 3 {
		t.Fatal("Int")
	}
	if _, ok := Int(map[string]any{"k": 3.5}, "k"); ok {
		t.Fatal("Int accepted a fraction")
	}
}

func TestBuildRefusesVerbsTheLogRejects(t *testing.T) {
	reset(t)
	Register("d", func(Env) (Toolset, string, error) {
		return fake{"d", []Spec{{Name: "z", Operation: "upload"}}}, "", nil
	})
	if _, _, err := Build(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), `"upload"`) {
		t.Fatalf("unknown verb accepted: %v", err)
	}
}

func TestWithholdOpenCommits(t *testing.T) {
	in := map[string]any{"to": Private{Value: map[string]any{"name": "Ada", "zip": "20001"}}, "n": 2.0}
	pub, _, ops := WithholdOpen(in)
	m := pub.(map[string]any)["to"].(map[string]any)
	if len(ops) != 1 || m["commitment"] != ops[0]["commitment"] || private.CheckOpening(ops[0]) != nil {
		t.Fatalf("marker %v openings %v", m, ops)
	}
	if fmt.Sprint(ops[0]["value"]) != fmt.Sprint(map[string]any{"name": "Ada", "zip": "20001"}) {
		t.Fatal(ops[0]["value"])
	}
}
