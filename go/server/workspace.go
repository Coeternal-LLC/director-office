package server

import (
	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/directorbrowser"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
)

// The independently pinned account is used for BOTH audit activity and
// billing. A stale personal account setting fails before a token is sent.
func workspaceSources(getenv func(string) string, _ *office.Office) []collect.Source {
	account := getenv("CLOUDFLARE_ACCOUNT_ID")
	if sites := getenv("SITES_ACCOUNT_ID"); sites != "" {
		if account != "" && account != sites {
			account = ""
		} else {
			account = sites
		}
	}
	audit, billing := getenv("CLOUDFLARE_AUDIT_TOKEN"), getenv("CLOUDFLARE_BILLING_READ_TOKEN")
	if audit == "" && billing == "" {
		return nil
	}
	if billing == "" {
		billing = audit
	}
	return []collect.Source{collect.NewSitesRecords(account, audit, false), collect.NewSitesRecords(account, billing, true)}
}

func (s *server) attachDirectorBrowser(getenv func(string) string) {
	if path := getenv("OFFICE_DIRECTOR_PAGES"); path != "" && s.ops != nil {
		s.office.DirectorPages = &directorbrowser.Snapshot{Path: path, Permitted: func() bool { return s.ops.permit("6.7") }}
	}
}
