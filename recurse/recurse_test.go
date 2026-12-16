package recurse

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/scott/dns/cache"
	"github.com/scott/dns/config"
	"github.com/scott/dns/dnssecval"
)

func noLocalA(string) (net.IP, uint32, bool)     { return nil, 0, false }
func noLocalCNAME(string) (string, uint32, bool) { return "", 0, false }

// fakeUpstream answers A queries for every name with 192.0.2.1 while ok is set,
// and with SERVFAIL otherwise. It counts the queries it sees.
type fakeUpstream struct {
	ok      atomic.Bool
	queries atomic.Int32
	srv     *dns.Server
}

func startUpstream(t *testing.T, addr string) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{}
	f.ok.Store(true)
	f.srv = &dns.Server{Addr: addr, Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		f.queries.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		if !f.ok.Load() {
			m.Rcode = dns.RcodeServerFailure
		} else {
			rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 192.0.2.1")
			m.Answer = []dns.RR{rr}
		}
		w.WriteMsg(m)
	})}
	go f.srv.ListenAndServe()
	t.Cleanup(func() { f.srv.Shutdown() })
	time.Sleep(50 * time.Millisecond)
	return f
}

func newForwarder(t *testing.T, upstream string, stale int) *Resolver {
	t.Helper()
	r := New(config.ParsedRecursion{
		Enabled:      true,
		Mode:         config.RecursionModeFull,
		Upstream:     []string{upstream},
		Timeout:      1,
		MaxDepth:     10,
		StaleEnabled: stale > 0,
		StaleMaxAge:  stale,
	}, nil)
	// The fake upstream's unsigned answers can't chain to the real root anchors
	r.validateFn = func(*dns.Msg, string, uint16) dnssecval.ValidationResult {
		return dnssecval.ValidationResult{Insecure: true}
	}
	return r
}

// Prefetch used to query upstream and throw the answer away.
func TestPrefetchCachesAnswers(t *testing.T) {
	up := startUpstream(t, "127.0.0.1:15374")
	r := newForwarder(t, "127.0.0.1:15374", 0)

	if cached, _ := r.Prefetch([]string{"warm.example"}); cached != 1 {
		t.Fatalf("Prefetch cached %d, want 1", cached)
	}
	before := up.queries.Load()
	res := r.ResolveA("warm.example.", 0, noLocalA, noLocalCNAME)
	if res.Status != StatusFound || len(res.IPs) != 1 {
		t.Fatalf("got %+v, want the prefetched address", res)
	}
	if up.queries.Load() != before {
		t.Error("lookup after Prefetch went upstream again: Prefetch did not cache")
	}
}

// A failed lookup is reported as failed (and cached as such), not as "no records".
func TestFailedLookupIsFailed(t *testing.T) {
	up := startUpstream(t, "127.0.0.1:15375")
	up.ok.Store(false)
	r := newForwarder(t, "127.0.0.1:15375", 0)

	for attempt := 0; attempt < 2; attempt++ {
		res := r.ResolveA("down.example.", 0, noLocalA, noLocalCNAME)
		if res.Status != StatusFailed || res.Found {
			t.Fatalf("attempt %d: got %+v, want StatusFailed", attempt, res)
		}
	}
	if e, _, ok := r.cache.Get(cache.Key("down.example.", dns.TypeA)); !ok || !e.Failed {
		t.Fatalf("failure not cached as failed: %+v ok=%v", e, ok)
	}
}

// A background refresh of a stale answer that fails keeps the stale answer.
func TestFailedRefreshKeepsStaleAnswer(t *testing.T) {
	up := startUpstream(t, "127.0.0.1:15376")
	r := newForwarder(t, "127.0.0.1:15376", 300)
	key := cache.Key("stale.example.", dns.TypeA)
	r.cache.Set(key, []net.IP{net.ParseIP("192.0.2.9")}, nil, 1)
	time.Sleep(1100 * time.Millisecond) // now stale

	up.ok.Store(false)
	res := r.ResolveA("stale.example.", 0, noLocalA, noLocalCNAME)
	if res.Status != StatusFound || !res.IPs[0].Equal(net.ParseIP("192.0.2.9")) {
		t.Fatalf("got %+v, want the stale answer", res)
	}
	time.Sleep(1500 * time.Millisecond) // let the background refresh fail
	if res := r.ResolveA("stale.example.", 0, noLocalA, noLocalCNAME); res.Status != StatusFound {
		t.Fatalf("after a failed refresh got %+v, want the stale answer still", res)
	}
}

func TestNegativeTTLUsesSOAMinimum(t *testing.T) {
	soa, _ := dns.NewRR("example. 300 IN SOA ns.example. h.example. 1 3600 600 86400 120")
	if got := negativeTTL(soa.(*dns.SOA)); got != 120 {
		t.Errorf("negativeTTL = %d, want 120 (the SOA minimum)", got)
	}
	if got := negativeTTL(nil); got != defaultNegativeTTL {
		t.Errorf("negativeTTL(nil) = %d, want %d", got, defaultNegativeTTL)
	}
}

// A referral without glue (every Azure DNS zone: its NS names are in
// azure-dns.com/.net/...) must yield every NS server, not just the first.
func TestGluelessDelegationUsesEveryNS(t *testing.T) {
	r := New(config.ParsedRecursion{Enabled: true, Mode: config.RecursionModeFull, Timeout: 1, MaxDepth: 10}, nil)
	resp := new(dns.Msg)
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		ns := []string{"ns1.example-dns.com.", "ns2.example-dns.net.", "ns3.example-dns.org.", "ns4.example-dns.info."}[i]
		rr, _ := dns.NewRR("dev.example. 172800 IN NS " + ns)
		resp.Ns = append(resp.Ns, rr)
		r.cache.Set(cache.Key(ns, dns.TypeA), []net.IP{net.ParseIP(ip)}, nil, 300)
	}
	servers, zone, _ := r.extractDelegationWithZone(resp)
	if zone != "dev.example." {
		t.Errorf("zone = %q", zone)
	}
	if len(servers) != 4 {
		t.Fatalf("got %d servers %v, want all 4 NS addresses", len(servers), servers)
	}
}
