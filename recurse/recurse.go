package recurse

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/scott/dns/cache"
	"github.com/scott/dns/config"
	"github.com/scott/dns/dnssecval"
	"golang.org/x/sync/singleflight"
)

// maxIterativeDepth is the maximum depth for iterative resolution.
// This must be higher than config.MaxDepth because iterative resolution
// increments depth for both delegation hops (root→TLD→auth) AND CNAME follows.
// A domain with 3 CNAMEs and 3 delegation hops per CNAME needs ~12 depth levels.
const maxIterativeDepth = 30

// Root DNS servers (IANA root servers)
var rootServers = []string{
	"198.41.0.4:53",     // a.root-servers.net
	"170.247.170.2:53",  // b.root-servers.net
	"192.33.4.12:53",    // c.root-servers.net
	"199.7.91.13:53",    // d.root-servers.net
	"192.203.230.10:53", // e.root-servers.net
	"192.5.5.241:53",    // f.root-servers.net
	"192.112.36.4:53",   // g.root-servers.net
	"198.97.190.53:53",  // h.root-servers.net
	"192.36.148.17:53",  // i.root-servers.net
	"192.58.128.30:53",  // j.root-servers.net
	"193.0.14.129:53",   // k.root-servers.net
	"199.7.83.42:53",    // l.root-servers.net
	"202.12.27.33:53",   // m.root-servers.net
}

// delegation represents a cached NS delegation
type delegation struct {
	servers   []string  // NS server addresses (IP:port)
	expiresAt time.Time // When this delegation expires
}

// isRootServers checks if the given nameservers slice is the root servers list.
// Uses pointer comparison to detect the exact rootServers variable, preventing
// false positives with TLDs that happen to have 13 delegation addresses (e.g., .lv).
func isRootServers(servers []string) bool {
	if len(servers) == 0 || len(servers) != len(rootServers) {
		return false
	}
	return &servers[0] == &rootServers[0]
}

// Resolver handles recursive DNS queries
type Resolver struct {
	config      config.ParsedRecursion
	client      *dns.Client
	servers     []string
	iterative   bool                                                      // true if doing iterative resolution from root
	cache       *cache.Cache                                              // TTL-based response cache
	validator   *dnssecval.Validator                                      // DNSSEC validator
	validateFn  func(*dns.Msg, string, uint16) dnssecval.ValidationResult // test seam; nil in production
	delegations sync.Map                                                  // zone name -> *delegation (cached NS records)
	nsResolve   singleflight.Group                                        // dedup concurrent NS IP resolutions
}

// New creates a new recursive resolver. anchors holds the long-lived root
// trust anchor state; nil uses the built-in anchors without persistence.
func New(cfg config.ParsedRecursion, anchors *dnssecval.TrustAnchors) *Resolver {
	servers := cfg.Upstream
	iterative := false

	if len(servers) == 0 {
		// No upstream configured - use iterative resolution from root
		servers = rootServers
		iterative = true
	} else {
		// Ensure all servers have port
		for i, s := range servers {
			if !strings.Contains(s, ":") {
				servers[i] = s + ":53"
			}
		}
	}

	// Create cache with stale support if enabled
	var c *cache.Cache
	if cfg.StaleEnabled && cfg.StaleMaxAge > 0 {
		c = cache.NewWithStale(10000, time.Duration(cfg.StaleMaxAge)*time.Second)
	} else {
		c = cache.New(10000)
	}

	r := &Resolver{
		config:    cfg,
		client:    &dns.Client{Timeout: time.Duration(cfg.Timeout) * time.Second},
		servers:   servers,
		iterative: iterative,
		cache:     c,
		validator: dnssecval.New(anchors), // DNSSEC validator
	}

	// Set the query function for DNSSEC validation
	r.validator.SetQueryFunc(r.queryForValidation)

	// Start background prefetch loop if threshold is set
	if cfg.PrefetchThreshold > 0 {
		go r.prefetchLoop()
	}

	return r
}

// getDelegation returns cached NS servers for a zone if not expired
func (r *Resolver) getDelegation(zone string) ([]string, bool) {
	if val, ok := r.delegations.Load(zone); ok {
		d := val.(*delegation)
		if time.Now().Before(d.expiresAt) {
			return d.servers, true
		}
		// Expired - delete it
		r.delegations.Delete(zone)
	}
	return nil, false
}

// resolveNSIP resolves a nameserver hostname to IPs with caching and singleflight dedup.
// This prevents thundering herd when many concurrent queries need the same NS IP.
func (r *Resolver) resolveNSIP(nsName string) ([]net.IP, uint32, bool) {
	// Check cache first
	cacheKey := cache.Key(nsName, dns.TypeA)
	if entry, _, ok := r.cache.Get(cacheKey); ok && !entry.Negative && len(entry.IPs) > 0 {
		return entry.IPs, entry.TTL, true
	}

	// Singleflight: only one goroutine resolves, others wait
	type nsResult struct {
		ips []net.IP
		ttl uint32
	}
	val, _, _ := r.nsResolve.Do(cacheKey, func() (interface{}, error) {
		// Double-check cache (another goroutine may have populated it)
		if entry, _, ok := r.cache.Get(cacheKey); ok && !entry.Negative && len(entry.IPs) > 0 {
			return &nsResult{ips: entry.IPs, ttl: entry.TTL}, nil
		}
		lk := r.queryIterative(nsName, dns.TypeA, rootServers, 0)
		if lk.status == StatusFound && len(lk.ips) > 0 {
			r.cache.Set(cacheKey, lk.ips, nil, lk.ttl)
			return &nsResult{ips: lk.ips, ttl: lk.ttl}, nil
		}
		return nil, errors.New("NS resolution failed")
	})
	if val != nil {
		res := val.(*nsResult)
		return res.ips, res.ttl, true
	}
	return nil, 0, false
}

// setDelegation caches NS servers for a zone with TTL
func (r *Resolver) setDelegation(zone string, servers []string, ttl uint32) {
	if len(servers) == 0 {
		return
	}
	// Cap TTL at 1 hour
	if ttl > 3600 {
		ttl = 3600
	}
	r.delegations.Store(zone, &delegation{
		servers:   servers,
		expiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
	})
}

// findCachedDelegation finds the closest cached delegation for a name
// Returns the servers and the zone they're for
func (r *Resolver) findCachedDelegation(name string) ([]string, string) {
	// Try progressively shorter names to find closest delegation
	// e.g., for "www.google.com.", try "www.google.com.", "google.com.", "com.", "."
	parts := strings.Split(strings.TrimSuffix(name, "."), ".")
	for i := 0; i < len(parts); i++ {
		zone := strings.Join(parts[i:], ".") + "."
		if servers, ok := r.getDelegation(zone); ok {
			return servers, zone
		}
	}
	// Also check root
	if servers, ok := r.getDelegation("."); ok {
		return servers, "."
	}
	return nil, ""
}

// queryForValidation performs iterative resolution for DNSSEC validation (DNSKEY/DS)
func (r *Resolver) queryForValidation(name string, qtype uint16) (*dns.Msg, error) {
	name = dns.Fqdn(name)

	// If we have upstream resolvers configured, use them
	if !r.iterative && len(r.servers) > 0 {
		return r.queryForValidationForward(name, qtype)
	}

	// Start from the closest cached delegation. DS records live in the parent
	// zone, so look up the delegation of the parent name for those.
	lookup := name
	if qtype == dns.TypeDS && name != "." {
		if i := strings.Index(name, "."); i < len(name)-1 {
			lookup = name[i+1:]
		} else {
			lookup = "."
		}
	}
	if servers, _ := r.findCachedDelegation(lookup); servers != nil {
		if resp, err := r.queryForValidationIterative(name, qtype, servers, 0); err == nil {
			return resp, nil
		}
	}
	return r.queryForValidationIterative(name, qtype, rootServers, 0)
}

// QueryRootDNSKEY fetches the root DNSKEY RRset with signatures, for RFC 5011
// trust anchor refresh.
func (r *Resolver) QueryRootDNSKEY() (*dns.Msg, error) {
	if !r.config.Enabled {
		return nil, dnssecval.ErrRefreshSkipped
	}
	return r.queryForValidation(".", dns.TypeDNSKEY)
}

// exchangeValidation sends a validation query, retrying over TCP if the UDP
// response was truncated (DNSKEY RRsets with signatures are often large).
func (r *Resolver) exchangeValidation(m *dns.Msg, server string) (*dns.Msg, error) {
	resp, _, err := r.client.Exchange(m, server)
	if err == nil && resp != nil && resp.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: r.client.Timeout}
		resp, _, err = tcp.Exchange(m, server)
	}
	return resp, err
}

// queryForValidationForward queries upstream resolvers for DNSKEY/DS
func (r *Resolver) queryForValidationForward(name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true)
	m.CheckingDisabled = true

	for _, server := range r.servers {
		if !strings.Contains(server, ":") {
			server = server + ":53"
		}
		resp, err := r.exchangeValidation(m, server)
		if err != nil {
			continue
		}
		if resp != nil && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
			return resp, nil
		}
	}

	return nil, errors.New("query failed")
}

// queryForValidationIterative does iterative resolution for DNSKEY/DS queries
func (r *Resolver) queryForValidationIterative(name string, qtype uint16, servers []string, depth int) (*dns.Msg, error) {
	if depth > 15 {
		return nil, errors.New("max depth exceeded")
	}

	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	m.SetEdns0(4096, true)

	for _, server := range servers {
		if !strings.Contains(server, ":") {
			server = server + ":53"
		}

		resp, err := r.exchangeValidation(m, server)
		if err != nil {
			continue
		}
		if resp == nil {
			continue
		}

		// Got authoritative answer
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
			return resp, nil
		}

		// NXDOMAIN or no data
		if resp.Rcode == dns.RcodeNameError {
			return resp, nil
		}

		// Check for delegation
		if len(resp.Ns) > 0 {
			nextServers := r.extractDelegationAddrs(resp)
			if len(nextServers) > 0 {
				return r.queryForValidationIterative(name, qtype, nextServers, depth+1)
			}

			// No glue records - need to resolve NS names
			for _, rr := range resp.Ns {
				if ns, ok := rr.(*dns.NS); ok {
					nsIPs, _, found := r.resolveNSIP(ns.Ns)
					if found && len(nsIPs) > 0 {
						nsServer := nsIPs[0].String() + ":53"
						return r.queryForValidationIterative(name, qtype, []string{nsServer}, depth+1)
					}
				}
			}
		}

		// No answer, no delegation - try to use SOA for negative response
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == 0 {
			return resp, nil // NODATA response
		}
	}

	return nil, errors.New("query failed")
}

// extractDelegationAddrs extracts just the IP addresses from glue records
func (r *Resolver) extractDelegationAddrs(resp *dns.Msg) []string {
	var nsNames []string
	var servers []string

	for _, rr := range resp.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			nsNames = append(nsNames, ns.Ns)
		}
	}

	// Get glue records - prefer IPv4
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok {
			for _, nsName := range nsNames {
				if strings.EqualFold(a.Hdr.Name, nsName) {
					servers = append(servers, a.A.String()+":53")
					break
				}
			}
		}
	}

	return servers
}

// Status says what a recursive lookup established. Only StatusFound has
// records; the server turns each of the others into its own response
// (NODATA, NXDOMAIN, SERVFAIL or REFUSED), never into an empty answer.
type Status int

const (
	StatusNone     Status = iota // nothing was looked up (a local-only miss)
	StatusFound                  // records found
	StatusNoData                 // the name exists, without records of this type
	StatusNXDomain               // the name does not exist
	StatusFailed                 // no usable answer: timeouts, SERVFAIL/REFUSED from every server, too deep
	StatusBogus                  // the answer failed DNSSEC validation
	StatusRefused                // recursion is off, or not allowed for this name (partial mode)
)

// validate checks an answer's DNSSEC. Tests replace validateFn to accept the
// unsigned answers of a fake upstream (which can never chain to the real root).
func (r *Resolver) validate(resp *dns.Msg, name string, qtype uint16) dnssecval.ValidationResult {
	if r.validateFn != nil {
		return r.validateFn(resp, name, qtype)
	}
	return r.validator.ValidateResponse(resp, name, qtype)
}

// lookup is what one external query established.
type lookup struct {
	ips    []net.IP
	cnames []string
	ttl    uint32
	status Status
	soa    *dns.SOA
}

func failedLookup() lookup { return lookup{status: StatusFailed} }

// negativeLookup reads a NXDOMAIN or NODATA answer, keeping its SOA.
func negativeLookup(resp *dns.Msg) lookup {
	lk := lookup{status: StatusNoData}
	if resp.Rcode == dns.RcodeNameError {
		lk.status = StatusNXDomain
	}
	for _, rr := range resp.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			lk.soa = soa
			break
		}
	}
	return lk
}

// negativeTTL is how long a NXDOMAIN/NODATA may be cached: the lower of the
// SOA record's TTL and its MINIMUM field (RFC 2308 s5).
func negativeTTL(soa *dns.SOA) uint32 {
	if soa == nil {
		return defaultNegativeTTL
	}
	ttl := soa.Hdr.Ttl
	if soa.Minttl < ttl {
		ttl = soa.Minttl
	}
	if ttl == 0 {
		ttl = 1
	}
	return ttl
}

// chainEnd is what a query for a name whose CNAME chain ends in target
// establishes, given what was found for target. A target that does not exist,
// or has no records of the type, is NODATA for the name asked about: that
// name exists (it is the CNAME).
func chainEnd(target lookup) lookup {
	if target.status == StatusNXDomain {
		target.status = StatusNoData
	}
	return target
}

// failedCacheTTL is how long a failed lookup is remembered, so a burst of
// retries is answered SERVFAIL without each waiting on the upstream again.
const failedCacheTTL = 5

// maxNSResolve caps how many glueless NS names of one zone are resolved.
const maxNSResolve = 8

// defaultNegativeTTL is used for a negative answer that came without an SOA.
const defaultNegativeTTL = 30

// Result holds the result of a recursive query
type Result struct {
	IPs       []net.IP // Resolved IP addresses
	CNAMEs    []string // CNAME chain followed
	TTL       uint32   // Minimum TTL from the chain
	Found     bool     // Whether resolution succeeded
	Status    Status   // What the lookup established (see Status)
	SOA       *dns.SOA // For StatusNoData/StatusNXDomain: the SOA to put in the authority section
	FromLocal bool     // Whether result came from local resolution
	Secure    bool     // DNSSEC validated
	Insecure  bool     // Zone not signed
	Bogus     bool     // DNSSEC validation failed
	WhyBogus  string   // Reason for bogus result
}

// ResolveA resolves A records, following CNAMEs if necessary
// localLookup is called to check local records first
func (r *Resolver) ResolveA(name string, depth int, localLookup func(string) (net.IP, uint32, bool), localCNAME func(string) (string, uint32, bool)) Result {
	return r.resolve(name, dns.TypeA, depth, false, localLookup, localCNAME)
}

// ResolveAAAA resolves AAAA records, following CNAMEs if necessary
func (r *Resolver) ResolveAAAA(name string, depth int, localLookup func(string) (net.IP, uint32, bool), localCNAME func(string) (string, uint32, bool)) Result {
	return r.resolve(name, dns.TypeAAAA, depth, false, localLookup, localCNAME)
}

// ResolveAExternal resolves A records, always allowing external queries (for ALIAS)
// This bypasses partial mode restrictions
func (r *Resolver) ResolveAExternal(name string, localLookup func(string) (net.IP, uint32, bool), localCNAME func(string) (string, uint32, bool)) Result {
	return r.resolve(name, dns.TypeA, 0, true, localLookup, localCNAME)
}

// ResolveAAAAExternal resolves AAAA records, always allowing external queries (for ALIAS)
func (r *Resolver) ResolveAAAAExternal(name string, localLookup func(string) (net.IP, uint32, bool), localCNAME func(string) (string, uint32, bool)) Result {
	return r.resolve(name, dns.TypeAAAA, 0, true, localLookup, localCNAME)
}

func (r *Resolver) resolve(name string, qtype uint16, depth int, forceExternal bool, localLookup func(string) (net.IP, uint32, bool), localCNAME func(string) (string, uint32, bool)) Result {
	result := Result{TTL: 0xFFFFFFFF}

	if depth > r.config.MaxDepth {
		result.Status = StatusFailed
		return result
	}

	// Normalize name
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}

	// First, try local A/AAAA lookup
	if ip, ttl, found := localLookup(name); found {
		result.IPs = append(result.IPs, ip)
		if ttl < result.TTL {
			result.TTL = ttl
		}
		result.Found = true
		result.Status = StatusFound
		result.FromLocal = true
		return result
	}

	// Check for local CNAME
	if target, ttl, found := localCNAME(name); found {
		result.CNAMEs = append(result.CNAMEs, name)
		if ttl < result.TTL {
			result.TTL = ttl
		}
		// Recursively resolve the CNAME target - allow external since we're following a CNAME
		subResult := r.resolve(target, qtype, depth+1, true, localLookup, localCNAME)
		result.CNAMEs = append(result.CNAMEs, subResult.CNAMEs...)
		result.IPs = append(result.IPs, subResult.IPs...)
		if subResult.TTL < result.TTL {
			result.TTL = subResult.TTL
		}
		result.Found = subResult.Found
		result.FromLocal = subResult.FromLocal
		result.Bogus = subResult.Bogus
		result.Status = chainEnd(lookup{status: subResult.Status}).status
		result.SOA = subResult.SOA
		return result
	}

	// Not found locally, check if we should do external resolution
	if !r.config.Enabled {
		result.Status = StatusRefused
		return result
	}

	// In partial mode, only recurse if:
	// - We're following a CNAME chain (depth > 0), or
	// - External resolution was explicitly requested (forceExternal, e.g., for ALIAS)
	// This prevents us from being an open resolver for arbitrary queries
	if r.config.Mode == config.RecursionModePartial && depth == 0 && !forceExternal {
		// Not following a CNAME and not explicitly allowed - don't recurse
		result.Status = StatusRefused
		return result
	}

	// Check cache first
	cacheKey := cache.Key(name, qtype)
	if entry, stale, ok := r.cache.Get(cacheKey); ok {
		if entry.Negative {
			result.Bogus = entry.Bogus
			result.TTL = entry.TTL
			result.SOA = entry.SOA
			switch {
			case entry.Bogus:
				result.Status = StatusBogus
			case entry.Failed:
				result.Status = StatusFailed
			case entry.NXDomain:
				result.Status = StatusNXDomain
			default:
				result.Status = StatusNoData
			}
			return result
		}

		// If entry is stale, refresh it in the background (and keep serving it
		// if the refresh fails)
		if stale && !entry.Fetching {
			r.cache.MarkFetching(cacheKey, true)
			go func() {
				defer r.cache.MarkFetching(cacheKey, false)
				r.fetch(name, qtype, depth, true)
			}()
		}

		result.IPs = entry.IPs
		result.CNAMEs = entry.CNAMEs
		result.TTL = entry.TTL
		result.Found = true
		result.Status = StatusFound
		result.FromLocal = false
		return result
	}

	lk := r.fetch(name, qtype, depth, false)
	result.Status = lk.status
	switch lk.status {
	case StatusFound:
		result.IPs = lk.ips
		result.CNAMEs = append(result.CNAMEs, lk.cnames...)
		if lk.ttl < result.TTL {
			result.TTL = lk.ttl
		}
		result.Found = true
		result.FromLocal = false
	case StatusBogus:
		result.Bogus = true
	case StatusNoData, StatusNXDomain:
		result.SOA = lk.soa
		result.TTL = negativeTTL(lk.soa)
	}
	return result
}

// fetch queries upstream and caches what it established. A failure is cached
// only briefly, and never over a usable entry when keepOnFailure is set (a
// background refresh of a stale answer keeps serving it).
func (r *Resolver) fetch(name string, qtype uint16, depth int, keepOnFailure bool) lookup {
	key := cache.Key(name, qtype)
	lk := r.queryExternal(name, qtype, depth)
	switch lk.status {
	case StatusFound:
		r.cache.Set(key, lk.ips, lk.cnames, lk.ttl)
	case StatusBogus:
		r.cache.SetBogus(key, 60)
	case StatusNoData, StatusNXDomain:
		r.cache.SetNegativeAnswer(key, negativeTTL(lk.soa), lk.status == StatusNXDomain, lk.soa)
	default:
		log.Printf("[recurse] lookup failed: %s %s", name, dns.TypeToString[qtype])
		if !keepOnFailure {
			r.cache.SetFailed(key, failedCacheTTL)
		}
	}
	return lk
}

// queryExternal queries upstream DNS servers
func (r *Resolver) queryExternal(name string, qtype uint16, depth int) lookup {
	if depth > r.config.MaxDepth {
		return failedLookup()
	}

	if r.iterative {
		return r.queryIterative(name, qtype, r.servers, depth)
	}
	return r.queryForward(name, qtype, depth)
}

// queryForward queries upstream resolvers (forwarding mode)
func (r *Resolver) queryForward(name string, qtype uint16, depth int) lookup {
	if depth > r.config.MaxDepth {
		return failedLookup()
	}

	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true

	// Set DNSSEC OK (DO) bit to request DNSSEC records
	m.SetEdns0(4096, true)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.config.Timeout)*time.Second)
	defer cancel()

	var errs []string
	for _, server := range r.servers {
		resp, _, err := r.client.ExchangeContext(ctx, m, server)
		if err != nil {
			errs = append(errs, server+": "+err.Error())
			continue
		}

		switch resp.Rcode {
		case dns.RcodeSuccess:
		case dns.RcodeNameError:
			return negativeLookup(resp)
		default:
			// SERVFAIL, REFUSED...: this server could not answer; try the next
			errs = append(errs, server+": "+dns.RcodeToString[resp.Rcode])
			continue
		}

		// Validate DNSSEC if records are signed
		valResult := r.validate(resp, name, qtype)
		if valResult.Bogus {
			// DNSSEC validation failed - return failure
			log.Printf("DNSSEC: Validation BOGUS for %s: %s", name, valResult.WhyBogus)
			return lookup{status: StatusBogus}
		}
		if valResult.Secure {
			log.Printf("DNSSEC: Validated SECURE for %s", name)
		}

		ips, cnames, ttl, found := r.extractRecords(resp, qtype)
		if found {
			return lookup{ips: ips, cnames: cnames, ttl: ttl, status: StatusFound}
		}

		// If we only got CNAMEs, follow them
		if len(cnames) > 0 {
			if finalTarget := r.getFinalCNAMETarget(resp); finalTarget != "" {
				more := r.queryForward(finalTarget, qtype, depth+1)
				if more.status == StatusFound {
					more.cnames = append(cnames, more.cnames...)
					if ttl < more.ttl {
						more.ttl = ttl
					}
					return more
				}
				if more.status == StatusFailed {
					errs = append(errs, server+": following "+finalTarget+" failed")
					continue
				}
				return chainEnd(more)
			}
		}

		// NOERROR without records of this type: NODATA
		return negativeLookup(resp)
	}

	if len(errs) > 0 {
		log.Printf("[recurse] forward %s %s failed: %s", name, dns.TypeToString[qtype], strings.Join(errs, "; "))
	}
	return failedLookup()
}

// queryIterative does iterative resolution starting from the given nameservers
// Queries all servers in parallel and uses the first successful response
func (r *Resolver) queryIterative(name string, qtype uint16, nameservers []string, depth int) lookup {
	if depth > maxIterativeDepth {
		log.Printf("[recurse] iterative %s %s failed: max depth exceeded", name, dns.TypeToString[qtype])
		return failedLookup()
	}

	// If starting from root servers, check for cached delegations to skip
	// redundant root→TLD→auth walks. This is critical for CNAME chains where
	// each hop would otherwise consume 2-3 depth levels for delegation.
	isRoot := isRootServers(nameservers)
	if isRoot {
		if cachedServers, _ := r.findCachedDelegation(name); cachedServers != nil {
			// Found a cached delegation closer to the target
			return r.queryIterative(name, qtype, cachedServers, depth+1)
		}
	}

	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false // Iterative - don't ask for recursion

	// Set DNSSEC OK (DO) bit to request DNSSEC records
	m.SetEdns0(4096, true)

	// Query result from parallel queries
	type queryResult struct {
		resp   *dns.Msg
		server string
		err    error
	}

	// Query all servers in parallel
	results := make(chan queryResult, len(nameservers))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, server := range nameservers {
		go func(srv string) {
			if !strings.Contains(srv, ":") {
				srv = srv + ":53"
			}
			resp, _, err := r.client.ExchangeContext(ctx, m, srv)
			results <- queryResult{resp: resp, server: srv, err: err}
		}(server)
	}

	// Collect results, use first successful one
	var lastResp *dns.Msg
	received := 0
	var errs []string
	var chainFailed bool
queryLoop:
	for received < len(nameservers) {
		select {
		case result := <-results:
			received++
			if result.err != nil {
				errs = append(errs, result.server+": "+result.err.Error())
				continue
			}
			if result.resp == nil {
				errs = append(errs, result.server+": nil response")
				continue
			}

			// Answer with records
			if result.resp.Rcode == dns.RcodeSuccess && len(result.resp.Answer) > 0 {
				// Validate DNSSEC if records are signed
				valResult := r.validate(result.resp, name, qtype)
				if valResult.Bogus {
					// DNSSEC validation failed - do NOT return results
					cancel()
					log.Printf("DNSSEC: Validation BOGUS for %s: %s", name, valResult.WhyBogus)
					return lookup{status: StatusBogus}
				}

				ips, cnames, ttl, found := r.extractRecords(result.resp, qtype)
				if found {
					cancel() // Cancel other pending queries
					return lookup{ips: ips, cnames: cnames, ttl: ttl, status: StatusFound}
				}

				// If we got CNAMEs, follow them
				if len(cnames) > 0 {
					if finalTarget := r.getFinalCNAMETarget(result.resp); finalTarget != "" {
						cancel()
						more := r.queryIterative(finalTarget, qtype, rootServers, depth+1)
						if more.status == StatusFound {
							more.cnames = append(cnames, more.cnames...)
							if ttl < more.ttl {
								more.ttl = ttl
							}
							return more
						}
						if more.status == StatusFailed {
							chainFailed = true
							errs = append(errs, result.server+": following "+finalTarget+" failed")
							break queryLoop
						}
						return chainEnd(more)
					}
				}
			}

			// Check for delegation (NS records in authority section)
			if len(result.resp.Ns) > 0 {
				nextServers, zone, ttl := r.extractDelegationWithZone(result.resp)
				if len(nextServers) > 0 {
					// Cache this delegation for future lookups
					r.setDelegation(zone, nextServers, ttl)
					cancel() // Cancel other pending queries
					return r.queryIterative(name, qtype, nextServers, depth+1)
				}
			}

			// NXDOMAIN - authoritative negative answer
			if result.resp.Rcode == dns.RcodeNameError {
				cancel()
				return negativeLookup(result.resp)
			}

			// NODATA: the zone's own server says the name has no records of this type
			if result.resp.Rcode == dns.RcodeSuccess && result.resp.Authoritative && len(result.resp.Answer) == 0 {
				cancel()
				return negativeLookup(result.resp)
			}

			if result.resp.Rcode != dns.RcodeSuccess {
				errs = append(errs, result.server+": "+dns.RcodeToString[result.resp.Rcode])
			}

			// Keep track of last response for fallback
			lastResp = result.resp

		case <-ctx.Done():
			// Timeout waiting for responses
			errs = append(errs, fmt.Sprintf("timed out with %d of %d servers answered", received, len(nameservers)))
			break queryLoop
		}
	}

	// If we got a response but couldn't use it, try delegation from last response
	if !chainFailed && lastResp != nil && len(lastResp.Ns) > 0 {
		nextServers, zone, ttl := r.extractDelegationWithZone(lastResp)
		if len(nextServers) > 0 {
			// Cache this delegation for future lookups
			r.setDelegation(zone, nextServers, ttl)
			return r.queryIterative(name, qtype, nextServers, depth+1)
		}
	}

	log.Printf("[recurse] iterative %s %s failed: %s", name, dns.TypeToString[qtype], strings.Join(errs, "; "))
	return failedLookup()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// extractDelegationWithZone extracts nameserver IPs from a delegation response
// Also returns the zone name and TTL for caching
func (r *Resolver) extractDelegationWithZone(resp *dns.Msg) ([]string, string, uint32) {
	var nsNames []string
	var ipv4Servers []string
	var ipv6Servers []string
	var zone string
	var ttl uint32 = 3600 // Default 1 hour

	// Get NS record names from authority section
	for _, rr := range resp.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			nsNames = append(nsNames, ns.Ns)
			if zone == "" {
				zone = ns.Hdr.Name
			}
			if ns.Hdr.Ttl < ttl {
				ttl = ns.Hdr.Ttl
			}
		}
	}

	// Try to find glue records in additional section
	for _, rr := range resp.Extra {
		switch v := rr.(type) {
		case *dns.A:
			for _, nsName := range nsNames {
				if strings.EqualFold(v.Hdr.Name, nsName) {
					ipv4Servers = append(ipv4Servers, v.A.String()+":53")
					break
				}
			}
		case *dns.AAAA:
			for _, nsName := range nsNames {
				if strings.EqualFold(v.Hdr.Name, nsName) {
					ipv6Servers = append(ipv6Servers, "["+v.AAAA.String()+"]:53")
					break
				}
			}
		}
	}

	// Return IPv4 first, then IPv6 as fallback
	servers := append(ipv4Servers, ipv6Servers...)

	// No glue (the NS names are outside the zone, as with every Azure DNS
	// zone): resolve every NS name, in parallel. Using only the first one left
	// each such zone with a single server for up to an hour, so one lost UDP
	// packet (5-20% to some anycast addresses) failed the whole lookup;
	// queryIterative asks all of a zone's servers at once and takes the first answer.
	if len(servers) == 0 && len(nsNames) > 0 {
		if len(nsNames) > maxNSResolve {
			nsNames = nsNames[:maxNSResolve]
		}
		found := make([][]string, len(nsNames))
		var wg sync.WaitGroup
		for i, nsName := range nsNames {
			wg.Add(1)
			go func(i int, nsName string) {
				defer wg.Done()
				if ips, _, ok := r.resolveNSIP(nsName); ok {
					for _, ip := range ips {
						found[i] = append(found[i], ip.String()+":53")
					}
				}
			}(i, nsName)
		}
		wg.Wait()
		for _, addrs := range found {
			servers = append(servers, addrs...)
		}
	}

	return servers, zone, ttl
}

// extractRecords extracts IPs and CNAMEs from a response
func (r *Resolver) extractRecords(resp *dns.Msg, qtype uint16) ([]net.IP, []string, uint32, bool) {
	var ips []net.IP
	var cnames []string
	var minTTL uint32 = 0xFFFFFFFF

	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA {
				ips = append(ips, v.A)
				if v.Hdr.Ttl < minTTL {
					minTTL = v.Hdr.Ttl
				}
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA {
				ips = append(ips, v.AAAA)
				if v.Hdr.Ttl < minTTL {
					minTTL = v.Hdr.Ttl
				}
			}
		case *dns.CNAME:
			cnames = append(cnames, v.Hdr.Name)
			if v.Hdr.Ttl < minTTL {
				minTTL = v.Hdr.Ttl
			}
		}
	}

	return ips, cnames, minTTL, len(ips) > 0
}

// getFinalCNAMETarget gets the final CNAME target from a response
func (r *Resolver) getFinalCNAMETarget(resp *dns.Msg) string {
	var target string
	for _, rr := range resp.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			target = cname.Target
		}
	}
	return target
}

// ErrDNSSECBogus is returned (wrapped) when an answer fails DNSSEC validation.
var ErrDNSSECBogus = errors.New("DNSSEC validation failed")

// QueryAny performs recursive resolution for any record type.
// It returns the full DNS response message, handling iterative resolution if configured.
// This is used for record types like MX, TXT, NS that need external resolution.
func (r *Resolver) QueryAny(name string, qtype uint16) (*dns.Msg, error) {
	if !r.config.Enabled {
		return nil, errors.New("recursion disabled")
	}

	// Normalize name
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}

	var resp *dns.Msg
	var err error
	if r.iterative {
		resp, err = r.queryAnyIterative(name, qtype, r.servers, 0)
	} else {
		resp, err = r.queryAnyForward(name, qtype)
	}
	if err != nil {
		return nil, err
	}

	// Validate DNSSEC if records are signed
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
		if valResult := r.validate(resp, name, qtype); valResult.Bogus {
			log.Printf("DNSSEC: Validation BOGUS for %s: %s", name, valResult.WhyBogus)
			return nil, fmt.Errorf("%w for %s: %s", ErrDNSSECBogus, name, valResult.WhyBogus)
		}
	}
	return resp, nil
}

// queryAnyForward queries upstream resolvers for any record type (forwarding mode)
func (r *Resolver) queryAnyForward(name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(r.config.Timeout)*time.Second)
	defer cancel()

	for _, server := range r.servers {
		if !strings.Contains(server, ":") {
			server = server + ":53"
		}
		resp, _, err := r.client.ExchangeContext(ctx, m, server)
		if err != nil {
			continue
		}
		if resp != nil && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
			return resp, nil
		}
	}

	return nil, errors.New("query failed: no response from upstream servers")
}

// queryAnyIterative does iterative resolution for any record type starting from root servers
func (r *Resolver) queryAnyIterative(name string, qtype uint16, nameservers []string, depth int) (*dns.Msg, error) {
	if depth > maxIterativeDepth {
		return nil, errors.New("max recursion depth exceeded")
	}

	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false // Iterative - don't ask for recursion
	m.SetEdns0(4096, true)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	type queryResult struct {
		resp   *dns.Msg
		server string
		err    error
	}

	results := make(chan queryResult, len(nameservers))
	for _, server := range nameservers {
		go func(srv string) {
			if !strings.Contains(srv, ":") {
				srv = srv + ":53"
			}
			resp, _, err := r.client.ExchangeContext(ctx, m, srv)
			results <- queryResult{resp: resp, server: srv, err: err}
		}(server)
	}

	received := 0
queryAnyLoop:
	for received < len(nameservers) {
		select {
		case result := <-results:
			received++
			if result.err != nil {
				continue
			}
			if result.resp == nil {
				continue
			}

			// Got authoritative answer with records
			if result.resp.Rcode == dns.RcodeSuccess && len(result.resp.Answer) > 0 {
				cancel()
				return result.resp, nil
			}

			// NXDOMAIN - authoritative negative answer
			if result.resp.Rcode == dns.RcodeNameError {
				cancel()
				return result.resp, nil
			}

			// Check for delegation (NS records in authority section)
			if len(result.resp.Ns) > 0 {
				nextServers, zone, ttl := r.extractDelegationWithZone(result.resp)
				if len(nextServers) > 0 {
					// Cache this delegation for future lookups
					r.setDelegation(zone, nextServers, ttl)
					cancel()
					return r.queryAnyIterative(name, qtype, nextServers, depth+1)
				}
			}

			// NODATA response (success but no answers)
			if result.resp.Rcode == dns.RcodeSuccess && len(result.resp.Answer) == 0 {
				cancel()
				return result.resp, nil
			}

		case <-ctx.Done():
			break queryAnyLoop
		}
	}

	return nil, errors.New("query failed: no successful response")
}

// ClearDNSSECCache clears the DNSSEC validation cache for a specific zone
// Call this when zone records are added/changed/deleted
func (r *Resolver) ClearDNSSECCache(zone string) {
	if r.validator != nil {
		r.validator.ClearCache(zone)
	}
}

// ClearAllDNSSECCaches clears all DNSSEC validation caches
func (r *Resolver) ClearAllDNSSECCaches() {
	if r.validator != nil {
		r.validator.ClearAllCaches()
	}
}

// DefaultPrefetchDomains is the default list of popular domains to pre-cache
var DefaultPrefetchDomains = []string{
	// Major search/services
	"google.com",
	"www.google.com",
	"googleapis.com",
	"youtube.com",
	"www.youtube.com",
	// Microsoft services
	"microsoft.com",
	"www.microsoft.com",
	"login.microsoftonline.com",
	"azure.com",
	// Amazon services
	"amazon.com",
	"www.amazon.com",
	"amazonaws.com",
	// Apple services
	"apple.com",
	"www.apple.com",
	"icloud.com",
	// Meta/Facebook
	"facebook.com",
	"www.facebook.com",
	"instagram.com",
	// Cloud providers
	"cloudflare.com",
	"github.com",
	"aws.amazon.com",
	// CDNs
	"cdn.cloudflare.net",
	"cloudfront.net",
	"akamaiedge.net",
	// DNS providers (for CNAME targets)
	"cloudflare-dns.com",
}

// Prefetch resolves a list of domains and caches them for faster future lookups
// This runs in parallel for efficiency
func (r *Resolver) Prefetch(domains []string) (cached int, errors int) {
	if !r.config.Enabled {
		return 0, 0
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	cachedCount := 0
	errorCount := 0

	// Limit concurrency to avoid overwhelming upstream servers
	semaphore := make(chan struct{}, 10)

	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			// Resolve A record
			lk := r.fetch(strings.ToLower(dns.Fqdn(d)), dns.TypeA, 0, true)
			mu.Lock()
			if lk.status == StatusFound && len(lk.ips) > 0 {
				cachedCount++
				log.Printf("[prefetch] Cached %s (%d IPs, TTL: %ds)", d, len(lk.ips), lk.ttl)
			} else {
				errorCount++
			}
			mu.Unlock()
		}(domain)
	}

	wg.Wait()
	return cachedCount, errorCount
}

// Warmup pre-caches the configured domains or defaults at startup
func (r *Resolver) Warmup() {
	if !r.config.Enabled {
		log.Printf("[prefetch] Recursion disabled, skipping warmup")
		return
	}

	// Get prefetch list from config or use defaults
	domains := r.config.Prefetch
	if len(domains) == 0 {
		domains = DefaultPrefetchDomains
		log.Printf("[prefetch] Using default domain list (%d domains)", len(domains))
	} else if len(domains) == 1 && domains[0] == "none" {
		log.Printf("[prefetch] Prefetching disabled by config")
		return
	} else {
		log.Printf("[prefetch] Using custom domain list (%d domains)", len(domains))
	}

	log.Printf("[prefetch] Starting cache warmup...")
	start := time.Now()
	cached, errors := r.Prefetch(domains)
	elapsed := time.Since(start)
	log.Printf("[prefetch] Warmup complete: %d cached, %d errors in %v", cached, errors, elapsed)
}

// prefetchLoop runs in the background and proactively refreshes popular cache entries
// before they expire
func (r *Resolver) prefetchLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	log.Printf("[prefetch] Background refresh enabled (threshold: %d hits, window: %.0f%%)",
		r.config.PrefetchThreshold, r.config.PrefetchWindow*100)

	for range ticker.C {
		if !r.config.Enabled {
			continue
		}

		candidates := r.cache.GetPrefetchCandidates(
			r.config.PrefetchThreshold,
			r.config.PrefetchWindow,
		)

		if len(candidates) == 0 {
			continue
		}

		log.Printf("[prefetch] Found %d entries to refresh", len(candidates))

		// Refresh each candidate
		refreshed := 0
		for _, candidate := range candidates {
			// Parse cache key back to name and type
			name, qtype := parseCacheKey(candidate.Key)
			if name == "" {
				continue
			}

			// Mark as fetching to prevent duplicate refreshes
			r.cache.MarkFetching(candidate.Key, true)

			// Do the refresh
			lk := r.fetch(name, qtype, 0, true)

			r.cache.MarkFetching(candidate.Key, false)

			if lk.status == StatusFound && len(lk.ips) > 0 {
				refreshed++
				log.Printf("[prefetch] Refreshed %s (hits: %d, new TTL: %ds)", name, candidate.HitCount, lk.ttl)
			}
		}

		if refreshed > 0 {
			log.Printf("[prefetch] Refreshed %d/%d entries", refreshed, len(candidates))
		}
	}
}

// parseCacheKey parses a cache key back to name and type
func parseCacheKey(key string) (string, uint16) {
	// Key format is "name:qtype" where qtype is stored as a rune
	if len(key) < 2 {
		return "", 0
	}
	lastColon := len(key) - 2 // character before last char
	if key[lastColon] != ':' {
		return "", 0
	}
	name := key[:lastColon]
	qtype := uint16(key[lastColon+1])
	return name, qtype
}
