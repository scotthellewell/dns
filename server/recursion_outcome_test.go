package server

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/scott/dns/config"
)

// A recursive lookup that fails must never reach the client as an empty
// NOERROR. Clients (macOS mDNSResponder included) cache that as "this name has
// no address", which made names such as ssh.dev.azure.com intermittently
// unresolvable through these servers whenever one upstream query timed out.

const upstreamSOA = "example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 120"

// (Positive answers are covered in package recurse: a fake upstream's unsigned
// records can't pass DNSSEC validation against the real root anchors here.)
//
// outcomeUpstream answers by name: found.example. has records, nodata.example.
// has none of the type, nx.example. does not exist, servfail.example. fails,
// and slow.example. never answers (so the query times out).
func outcomeUpstream(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	soa, _ := dns.NewRR(upstreamSOA)
	switch q.Name {
	case "found.example.":
		var rr dns.RR
		switch q.Qtype {
		case dns.TypeA:
			rr, _ = dns.NewRR(q.Name + " 300 IN A 192.0.2.10")
		case dns.TypeMX:
			rr, _ = dns.NewRR(q.Name + " 300 IN MX 10 mail.example.")
		}
		if rr != nil {
			m.Answer = []dns.RR{rr}
		} else {
			m.Ns = []dns.RR{soa}
		}
	case "nodata.example.":
		m.Ns = []dns.RR{soa}
	case "nx.example.":
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{soa}
	case "servfail.example.":
		m.Rcode = dns.RcodeServerFailure
	case "slow.example.":
		return // no reply: the server's query times out
	}
	w.WriteMsg(m)
}

func startOutcomeServer(t *testing.T, mode string) (addr string) {
	t.Helper()
	upstream := &dns.Server{Addr: "127.0.0.1:15364", Net: "udp", Handler: dns.HandlerFunc(outcomeUpstream)}
	go upstream.ListenAndServe()
	t.Cleanup(func() { upstream.Shutdown() })

	rawCfg := config.DefaultConfig()
	rawCfg.Recursion.Enabled = true
	rawCfg.Recursion.Mode = mode
	rawCfg.Recursion.Upstream = []string{"127.0.0.1:15364"}
	rawCfg.Recursion.Timeout = 1
	parsedCfg, err := rawCfg.Parse()
	if err != nil {
		t.Fatal(err)
	}
	srv := New(parsedCfg)
	front := &dns.Server{Addr: "127.0.0.1:15365", Net: "udp", Handler: dns.HandlerFunc(srv.ServeDNS)}
	go front.ListenAndServe()
	t.Cleanup(func() { front.Shutdown() })
	time.Sleep(100 * time.Millisecond)
	return "127.0.0.1:15365"
}

func ask(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	resp, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(msg, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

func soaIn(rrs []dns.RR) *dns.SOA {
	for _, rr := range rrs {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	return nil
}

func TestRecursionOutcomes(t *testing.T) {
	addr := startOutcomeServer(t, "full")

	cases := []struct {
		name    string
		rcode   int
		answers bool
		wantSOA bool
	}{
		{"nodata.example.", dns.RcodeSuccess, false, true},
		{"nx.example.", dns.RcodeNameError, false, true},
		{"servfail.example.", dns.RcodeServerFailure, false, false},
		{"slow.example.", dns.RcodeServerFailure, false, false},
	}
	for _, qtype := range []uint16{dns.TypeA, dns.TypeMX} {
		for _, c := range cases {
			// The second attempt is answered from the cache, which must give
			// the same outcome (the old negative cache turned every failure
			// into a 60-second empty answer).
			for attempt := 0; attempt < 2; attempt++ {
				resp := ask(t, addr, c.name, qtype)
				label := dns.TypeToString[qtype] + " " + c.name
				if resp.Rcode != c.rcode {
					t.Errorf("%s attempt %d: rcode = %s, want %s", label, attempt, dns.RcodeToString[resp.Rcode], dns.RcodeToString[c.rcode])
				}
				if resp.Authoritative {
					t.Errorf("%s attempt %d: recursive answer marked authoritative", label, attempt)
				}
				if got := len(resp.Answer) > 0; got != c.answers {
					t.Errorf("%s attempt %d: %d answers, want answers=%v", label, attempt, len(resp.Answer), c.answers)
				}
				soa := soaIn(resp.Ns)
				if c.wantSOA && soa == nil {
					t.Errorf("%s attempt %d: negative answer without the upstream SOA", label, attempt)
				}
				// Clients cache a negative answer for min(SOA TTL, MINIMUM) (RFC 2308 s5)
				if soa != nil && min(soa.Hdr.Ttl, soa.Minttl) > 120 {
					t.Errorf("%s attempt %d: SOA TTL %d / minimum %d let clients cache past the zone's negative TTL 120", label, attempt, soa.Hdr.Ttl, soa.Minttl)
				}
			}
		}
	}
}

// A failed lookup is SERVFAIL, an empty NOERROR is never sent for a name we
// are not authoritative for, and partial mode refuses names it won't recurse for.
func TestPartialModeRefusesExternalNames(t *testing.T) {
	addr := startOutcomeServer(t, "partial")
	resp := ask(t, addr, "nx.example.", dns.TypeA)
	if resp.Rcode != dns.RcodeRefused {
		t.Errorf("rcode = %s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
	if resp.Authoritative {
		t.Error("REFUSED for an external name marked authoritative")
	}
}
