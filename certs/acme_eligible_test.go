package certs

import "testing"

func TestACMEEligible(t *testing.T) {
	for domain, want := range map[string]bool{
		"dns-5.quicktechresults.com":  true,
		"dns-5.quicktechresults.com.": true,
		"localhost":                   false,
		"dns-server":                  false,
		"127.0.0.1":                   false,
		"::1":                         false,
		"router.home.lan":             false,
		"printer.local":               false,
		"44.184.148.23.in-addr.arpa":  false,
		"":                            false,
	} {
		if got := acmeEligible(domain); got != want {
			t.Errorf("acmeEligible(%q) = %v, want %v", domain, got, want)
		}
	}
}
