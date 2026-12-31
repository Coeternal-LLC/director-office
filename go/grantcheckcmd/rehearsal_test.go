package grantcheckcmd

import (
	"math"
	"testing"
)

func TestDelegationCannotAddSitesCostsLifetimeOrAuthority(t *testing.T) {
	parent := sampleGrant{site: "x.test", rights: read | release, expires: 30, version: 2, budget: 100, delegate: true}
	narrow := parent
	narrow.rights = read
	narrow.delegate = false
	if !parent.contains(narrow) || narrow.contains(narrow) {
		t.Fatal("incorrect delegation containment")
	}
	for name, widen := range map[string]func(*sampleGrant){
		"site":       func(g *sampleGrant) { g.site = "y.test" },
		"budget":     func(g *sampleGrant) { g.budget++ },
		"delegation": func(g *sampleGrant) { g.delegate = true },
		"expiry":     func(g *sampleGrant) { g.expires++ },
		"replaced":   func(g *sampleGrant) { g.version-- },
		"new rights": func(g *sampleGrant) { g.rights |= officeDeployment },
	} {
		broad := narrow
		widen(&broad)
		if parent.contains(broad) {
			t.Fatalf("broader child accepted: %s", name)
		}
	}
}

func TestCombinedAccessAndBudgetAtExecution(t *testing.T) {
	project := sampleGrant{site: "x.test", rights: projectCode | release, expires: 30, version: 1, budget: 100}
	change := sampleRelease{site: project.site, now: 10, activeVersion: 1, otherAccess: mailbox, spent: 80, committed: 10, charge: 10, capped: true}
	if err := change.check(project); err != nil {
		t.Fatal(err)
	}
	change.otherAccess |= recoveryDependency
	if err := change.check(project); err == nil || err.Error() != "combined access to protected recovery" {
		t.Fatal("indirect access allowed")
	}
	change.otherAccess &^= mailbox
	if err := change.check(project); err != nil {
		t.Fatal(err)
	}
	change.otherAccess |= directRecovery
	if change.check(project) == nil {
		t.Fatal("direct recovery allowed")
	}
	change.otherAccess = 0
	change.committed = math.MaxUint64
	if change.check(project) == nil {
		t.Fatal("aggregate overflow allowed")
	}
	change.committed = 0
	change.now = 30
	if change.check(project) == nil {
		t.Fatal("expiration boundary allowed")
	}
	change.now = 29
	project.rights = read
	if change.check(project) == nil {
		t.Fatal("read became release")
	}
}
