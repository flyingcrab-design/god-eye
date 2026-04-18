// Package all is the meta-package imported from main to trigger side-effect
// registration of every built-in Fase 0.6 adapter module. Importing
// god-eye/internal/modules/all is equivalent to importing each submodule
// individually and calling Register().
//
// Individual submodules avoid registering in their init() on purpose — that
// would make the registry state global and prevent tests from using a
// clean registry. Callers (main, tests) explicitly opt in by importing
// this package or calling RegisterAll.
package all

import (
	aimod "god-eye/internal/modules/ai"
	"god-eye/internal/modules/asn"
	"god-eye/internal/modules/brief"
	"god-eye/internal/modules/axfr"
	"god-eye/internal/modules/bruteforce"
	"god-eye/internal/modules/cloud"
	"god-eye/internal/modules/ctstream"
	"god-eye/internal/modules/dnsresolve"
	"god-eye/internal/modules/github"
	"god-eye/internal/modules/graphql"
	"god-eye/internal/modules/headers"
	"god-eye/internal/modules/httpprobe"
	"god-eye/internal/modules/javascript"
	"god-eye/internal/modules/jwt"
	"god-eye/internal/modules/nuclei"
	"god-eye/internal/modules/passive"
	"god-eye/internal/modules/permutation"
	"god-eye/internal/modules/ports"
	"god-eye/internal/modules/recursive"
	"god-eye/internal/modules/report"
	"god-eye/internal/modules/reversedns"
	"god-eye/internal/modules/security"
	"god-eye/internal/modules/smuggling"
	"god-eye/internal/modules/supplychain"
	"god-eye/internal/modules/takeover"
	"god-eye/internal/modules/vhost"
)

// RegisterAll registers every Fase 0.6 adapter module in the default
// registry. Call exactly once at program start — Register panics on
// duplicates, so calling twice is a bug.
func RegisterAll() {
	// Discovery (Fase 0 adapters + Fase 1 natives + supply chain from F2)
	passive.Register()
	bruteforce.Register()
	recursive.Register()
	axfr.Register()         // F1
	github.Register()       // F1
	ctstream.Register()     // F1 (opt-in)
	supplychain.Register()  // F2

	// Resolution
	dnsresolve.Register()
	permutation.Register() // F1 (opt-in)
	reversedns.Register()  // F1 (opt-in)
	vhost.Register()       // F1 (opt-in)
	asn.Register()         // F1 (opt-in)

	// Enrichment
	httpprobe.Register()
	ports.Register()

	// Analysis (F0 adapters + F2 natives)
	security.Register()
	takeover.Register()
	cloud.Register()
	javascript.Register()
	aimod.Register()
	graphql.Register()   // F2
	jwt.Register()       // F2
	headers.Register()   // F2
	smuggling.Register() // F2 (opt-in)
	nuclei.Register()    // F2 (opt-in — requires local nuclei-templates dir)

	// Reporting
	report.Register()
	brief.Register() // AI-assisted executive summary at scan end
}
