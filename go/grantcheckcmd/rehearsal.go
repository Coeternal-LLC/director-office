package grantcheckcmd

import "errors"

// A fixed fictional exercise. The input template cannot initialize this
// example and none of these functions are available to an Office service.
type sampleRights uint8

const (
	read sampleRights = 1 << iota
	release
	projectCode
	mailbox
	recoveryDependency
	directRecovery
	officeDeployment
)

type sampleGrant struct {
	site                     string
	rights                   sampleRights
	expires, version, budget uint64
	delegate                 bool
}

func (g sampleGrant) contains(child sampleGrant) bool {
	return g.delegate && !child.delegate && g.site == child.site && g.version == child.version &&
		child.rights&^g.rights == 0 && child.expires <= g.expires && child.budget <= g.budget
}

type sampleRelease struct {
	site                     string
	now, activeVersion       uint64 // zero activeVersion represents withdrawal
	otherAccess              sampleRights
	spent, committed, charge uint64
	capped, newRecurring     bool
}

func (r sampleRelease) check(g sampleGrant) error {
	switch {
	case r.activeVersion == 0 || r.activeVersion != g.version || r.now >= g.expires:
		return errors.New("expired or replaced")
	case g.site != r.site || g.rights&release == 0:
		return errors.New("outside assigned site")
	}
	combined := g.rights | r.otherAccess
	const indirect = mailbox | projectCode | recoveryDependency
	switch {
	case combined&indirect == indirect:
		return errors.New("combined access to protected recovery")
	case combined&(directRecovery|officeDeployment) != 0:
		return errors.New("reserved authority")
	case r.newRecurring:
		return errors.New("continuing commitment requires separate authority")
	case !r.capped:
		return errors.New("uncapped charge")
	}
	// Subtract in bounds rather than letting a sum overflow.
	remaining := g.budget
	for _, cost := range []uint64{r.spent, r.committed, r.charge} {
		if cost > remaining {
			return errors.New("aggregate budget exceeded")
		}
		remaining -= cost
	}
	return nil
}

func rehearsal() (map[string]string, error) {
	project := sampleGrant{site: "shop.example.test", rights: read | projectCode | release, expires: 20, version: 1, budget: 10000, delegate: true}
	child := sampleGrant{site: project.site, rights: read, expires: 19, version: project.version}
	broader := child
	broader.rights |= officeDeployment
	if !project.contains(child) || project.contains(broader) {
		return nil, errors.New("unexpected synthetic delegation")
	}
	normal := sampleRelease{site: project.site, now: 10, activeVersion: 1, otherAccess: mailbox, spent: 6000, committed: 3000, charge: 1000, capped: true}
	if err := normal.check(project); err != nil {
		return nil, err
	}
	checks := map[string]string{"assigned_release": "allowed", "narrower_grant": "allowed", "broader_grant": "withheld"}
	for name, change := range map[string]func(*sampleRelease){
		"other_site":               func(r *sampleRelease) { r.site = "other.example.test" },
		"project_mail_recovery":    func(r *sampleRelease) { r.otherAccess |= recoveryDependency },
		"office_deployment":        func(r *sampleRelease) { r.otherAccess = officeDeployment },
		"over_budget":              func(r *sampleRelease) { r.charge = 1001 },
		"uncapped":                 func(r *sampleRelease) { r.capped = false },
		"new_renewal":              func(r *sampleRelease) { r.newRecurring = true },
		"cached_after_replacement": func(r *sampleRelease) { r.activeVersion = 2 },
		"pending_after_withdrawal": func(r *sampleRelease) { r.activeVersion = 0 },
	} {
		attempt := normal
		change(&attempt)
		if attempt.check(project) == nil {
			return nil, errors.New("unexpected synthetic release in " + name)
		}
		checks[name] = "withheld"
	}
	return checks, nil
}
