package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Record reconciliation keeps every node's record set identical even when the
// change log misses something (a peer offline longer than the oplog is kept,
// a change made while a remote apply was in progress, a dropped connection).
//
// Each record is identified across the cluster by its content ID (zone, name,
// type and canonical rdata). A node's state is, per content ID, either a live
// record or a tombstone, each with a version time. Merging two states keeps
// the newer version of each content ID, so any two nodes that exchange states
// end up identical, whatever order the exchanges happen in.
//
// Auto-managed PTR records are not part of the shared state: every node
// derives them from its own A/AAAA records (see RepairRecords).

// tombstoneRetention is how long a deleted record is remembered. A node that
// is offline for longer than this can bring back records deleted meanwhile.
const tombstoneRetention = 30 * 24 * time.Hour

type recordTombstone struct {
	Zone      string    `json:"zone"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	DeletedAt time.Time `json:"deleted_at"`
}

// RecordState is one content ID's entry in a node's shared record state.
type RecordState struct {
	ContentID string    `json:"id"`
	Version   time.Time `json:"version"`
	Deleted   bool      `json:"deleted,omitempty"`
	Zone      string    `json:"zone"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Record    *Record   `json:"record,omitempty"`
}

// NormalizeRecordName returns name relative to zone, the form records are
// stored in. Names are often entered fully qualified ("www.example.com" or
// "www.example.com."); stored as-is they would be served with the zone
// appended a second time ("www.example.com.example.com"). The zone apex
// becomes "@", and a literal trailing "@" label left by some zone files
// ("_sip._tls.@") is dropped.
func NormalizeRecordName(name, zone string) string {
	n := strings.TrimSuffix(strings.TrimSpace(name), ".")
	z := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))

	for {
		lower := strings.ToLower(n)
		switch {
		case n == "" || n == "@" || (z != "" && lower == z):
			return "@"
		case z != "" && strings.HasSuffix(lower, "."+z):
			n = n[:len(n)-len(z)-1]
		case strings.HasSuffix(n, ".@"):
			n = strings.TrimSuffix(n, ".@")
		default:
			return n
		}
	}
}

// canonicalRecordData renders rdata in one form per meaning, for comparing
// records: canonical JSON, and for A/AAAA the address under "ip" in its
// standard text form. Zone imports stored addresses under "address" while
// the UI uses "ip", so the same record existed twice under different IDs.
func canonicalRecordData(rtype string, data json.RawMessage) string {
	if rtype == "A" || rtype == "AAAA" {
		var d AAAARecordData // same fields as ARecordData
		var fields map[string]interface{}
		if json.Unmarshal(data, &d) == nil && json.Unmarshal(data, &fields) == nil && len(fields) <= 2 {
			addr := d.GetIP()
			if ip := net.ParseIP(addr); ip != nil && (d.IP == "" || d.Address == "" || d.IP == d.Address) {
				b, _ := json.Marshal(map[string]string{"ip": ip.String()})
				return string(b)
			}
		}
	}
	return canonicalJSON(data)
}

// dataHash is the content hash used in content IDs, over the canonical form
// so the same rdata hashes the same whichever path wrote it.
func dataHash(rtype string, data json.RawMessage) string {
	sum := sha256.Sum256([]byte(canonicalRecordData(rtype, data)))
	return hex.EncodeToString(sum[:])[:16]
}

// legacyDataHash is the hash older builds put in content IDs: raw bytes.
// Deletes from those builds are still matched against it.
func legacyDataHash(data json.RawMessage) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

// stateAttrs is the part of a record, besides its content ID, that must match
// across nodes. Local IDs and timestamps differ per node and are left out.
func stateAttrs(r *Record) string {
	return fmt.Sprintf("ttl=%d enabled=%t weight=%d view=%s", r.TTL, r.Enabled, r.Weight, r.ViewID)
}

// syncable reports whether r belongs to the shared state.
func syncable(r *Record) bool {
	return !r.AutoManaged
}

func putTombstone(tx *bolt.Tx, contentID, zone, name, rtype string, at time.Time) error {
	b := tx.Bucket(BucketRecordTombstones)
	if b == nil {
		return nil
	}
	data, err := json.Marshal(recordTombstone{Zone: zone, Name: name, Type: rtype, DeletedAt: at})
	if err != nil {
		return err
	}
	return b.Put([]byte(contentID), data)
}

func clearTombstone(tx *bolt.Tx, contentID string) error {
	b := tx.Bucket(BucketRecordTombstones)
	if b == nil {
		return nil
	}
	return b.Delete([]byte(contentID))
}

// tombstoneRecord records that r was deleted, unless it is auto-managed.
func tombstoneRecord(tx *bolt.Tx, r *Record, at time.Time) error {
	if !syncable(r) {
		return nil
	}
	return putTombstone(tx, RecordContentID(r.Zone, r.Name, r.Type, r.Data), r.Zone, r.Name, r.Type, at)
}

func loadRecords(b *bolt.Bucket, key string) ([]Record, error) {
	v := b.Get([]byte(key))
	if v == nil {
		return nil, nil
	}
	var records []Record
	if err := json.Unmarshal(v, &records); err != nil {
		return nil, err
	}
	return records, nil
}

func saveRecords(b *bolt.Bucket, key string, records []Record) error {
	if len(records) == 0 {
		return b.Delete([]byte(key))
	}
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), data)
}

func loadZone(tx *bolt.Tx, name string) (*Zone, error) {
	v := tx.Bucket(BucketZones).Get([]byte(name))
	if v == nil {
		return nil, nil
	}
	var z Zone
	if err := json.Unmarshal(v, &z); err != nil {
		return nil, err
	}
	return &z, nil
}

// bumpZones increments the serial of each named zone once.
func bumpZones(tx *bolt.Tx, zones map[string]bool) {
	b := tx.Bucket(BucketZones)
	for name := range zones {
		z, err := loadZone(tx, name)
		if err != nil || z == nil {
			continue
		}
		bumpZoneSerial(tx, z)
		z.UpdatedAt = time.Now()
		if data, err := json.Marshal(z); err == nil {
			b.Put([]byte(z.Name), data)
		}
	}
}

// RepairRecords fixes local record data so that it can be compared with
// other nodes. It is idempotent and returns the number of changes made:
//   - names stored fully qualified are made relative to their zone
//   - records with identical content in the same RRset are merged into one,
//     keeping the most recently updated copy
//   - auto-managed PTRs are made to match the A/AAAA records they come from:
//     orphans and duplicates are removed and missing ones created
//   - tombstones past their retention are dropped
func (s *Store) RepairRecords() (int, error) {
	// This runs before every comparison with a peer, so look first and only
	// take a write transaction when something needs fixing.
	var pending int
	if err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		pending, err = s.repairRecordsTx(tx, false)
		return err
	}); err != nil || pending == 0 {
		return 0, err
	}
	var changes int
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		changes, err = s.repairRecordsTx(tx, true)
		return err
	})
	if err == nil && changes > 0 {
		log.Printf("[repair] Made %d record repairs", changes)
	}
	return changes, err
}

// repairRecordsTx does the work of RepairRecords. With write false it only
// counts what it would change (expired tombstones included).
func (s *Store) repairRecordsTx(tx *bolt.Tx, write bool) (int, error) {
	changes := 0
	{
		rb := tx.Bucket(BucketRecords)
		if rb == nil {
			return 0, nil
		}
		touched := map[string]bool{}

		// Read everything first; the bucket is rewritten below.
		original := map[string][]Record{}
		if err := rb.ForEach(func(k, v []byte) error {
			var recs []Record
			if err := json.Unmarshal(v, &recs); err != nil {
				if write {
					log.Printf("[repair] Skipping unreadable record set %s: %v", k, err)
				}
				return nil
			}
			original[string(k)] = recs
			return nil
		}); err != nil {
			return 0, err
		}

		// Normalize names and merge duplicates.
		merged := map[string][]Record{}
		keys := make([]string, 0, len(original))
		for k := range original {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, r := range original[k] {
				if n := NormalizeRecordName(r.Name, r.Zone); n != r.Name {
					if write {
						log.Printf("[repair] Renaming %s %s %q -> %q", r.Zone, r.Type, r.Name, n)
					}
					r.Name = n
					changes++
					touched[r.Zone] = true
				}
				nk := recordKey(r.Zone, r.Name, r.Type)
				merged[nk] = mergeDuplicate(merged[nk], r, &changes, touched, write)
			}
		}

		// Rebuild auto-managed PTRs.
		ptrChanges, err := s.repairAutoPTRs(tx, merged, touched, write)
		if err != nil {
			return 0, err
		}
		changes += ptrChanges

		expired, err := pruneTombstones(tx, write)
		if err != nil || !write || changes == 0 {
			return changes + expired, err
		}

		for k := range original {
			if _, ok := merged[k]; !ok {
				if err := rb.Delete([]byte(k)); err != nil {
					return 0, err
				}
			}
		}
		for k, recs := range merged {
			if err := saveRecords(rb, k, recs); err != nil {
				return 0, err
			}
		}
		if err := rebuildPTRIndex(tx, merged); err != nil {
			return 0, err
		}
		bumpZones(tx, touched)
		return changes, nil
	}
}

// mergeDuplicate adds r to set unless set already holds the same content, in
// which case the more recently updated of the two is kept. A user-created
// record is always kept over an auto-managed copy of it.
func mergeDuplicate(set []Record, r Record, changes *int, touched map[string]bool, logIt bool) []Record {
	content := canonicalRecordData(r.Type, r.Data)
	for i := range set {
		if canonicalRecordData(set[i].Type, set[i].Data) != content {
			continue
		}
		*changes++
		touched[r.Zone] = true
		keepNew := r.UpdatedAt.After(set[i].UpdatedAt)
		if set[i].AutoManaged != r.AutoManaged {
			keepNew = set[i].AutoManaged
		}
		if logIt {
			log.Printf("[repair] Merging duplicate %s %s %s (keeping %s)", r.Zone, r.Name, r.Type,
				map[bool]string{true: r.ID, false: set[i].ID}[keepNew])
		}
		if keepNew {
			set[i] = r
		}
		return set
	}
	return append(set, r)
}

type expectedPTR struct {
	zone, name, data string
	tenant           string
	source           Record
}

// repairAutoPTRs makes the auto-managed PTRs in recs match the A/AAAA
// records they are generated from.
func (s *Store) repairAutoPTRs(tx *bolt.Tx, recs map[string][]Record, touched map[string]bool, logIt bool) (int, error) {
	changes := 0
	expected := map[string]expectedPTR{} // source key -> PTR it should have
	zoneCache := map[string]*Zone{}
	getZone := func(name string) *Zone {
		if z, ok := zoneCache[name]; ok {
			return z
		}
		z, _ := loadZone(tx, name)
		zoneCache[name] = z
		return z
	}

	for _, set := range recs {
		for _, r := range set {
			if r.Type != "A" && r.Type != "AAAA" {
				continue
			}
			zone := getZone(r.Zone)
			if zone == nil {
				continue
			}
			ip := recordIP(&r)
			if ip == nil {
				continue
			}
			rz, err := s.getReverseZoneForIPInTx(tx, ip, zone.TenantID)
			if err != nil || rz == nil {
				continue
			}
			ptrName := ipToReverseName(ip, rz)
			if ptrName == "" {
				continue
			}
			data, _ := json.Marshal(PTRRecordData{Target: ptrTarget(r.Name, zone.Name)})
			expected[ptrSource(&r)] = expectedPTR{
				zone: rz.Name, name: ptrName, data: canonicalJSON(data), tenant: zone.TenantID, source: r,
			}
		}
	}

	// Drop auto PTRs that are orphaned, stale, or a second copy for a source.
	satisfied := map[string]bool{}
	for k, set := range recs {
		kept := set[:0]
		for _, r := range set {
			if r.Type == "PTR" && r.AutoManaged {
				e, ok := expected[r.SourceRecord]
				valid := ok && !satisfied[r.SourceRecord] &&
					e.zone == r.Zone && e.name == r.Name && e.data == canonicalJSON(r.Data)
				if !valid {
					if logIt {
						log.Printf("[repair] Removing stale auto PTR %s %s -> %s", r.Zone, r.Name, string(r.Data))
					}
					changes++
					touched[r.Zone] = true
					continue
				}
				satisfied[r.SourceRecord] = true
			}
			kept = append(kept, r)
		}
		recs[k] = kept // an empty set is removed from the bucket on save
	}

	// Create missing ones, unless a PTR with that content is already there.
	sources := make([]string, 0, len(expected))
	for src := range expected {
		sources = append(sources, src)
	}
	sort.Strings(sources)
	for _, src := range sources {
		if satisfied[src] {
			continue
		}
		e := expected[src]
		k := recordKey(e.zone, e.name, "PTR")
		present := false
		for _, r := range recs[k] {
			if canonicalJSON(r.Data) == e.data {
				present = true
				break
			}
		}
		if present {
			continue
		}
		if logIt {
			log.Printf("[repair] Creating missing auto PTR %s %s for %s", e.zone, e.name, src)
		}
		recs[k] = append(recs[k], Record{
			ID:           generateID(),
			Zone:         e.zone,
			Name:         e.name,
			Type:         "PTR",
			TTL:          e.source.TTL,
			Enabled:      true,
			Data:         json.RawMessage(e.data),
			AutoManaged:  true,
			SourceRecord: src,
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		})
		changes++
		touched[e.zone] = true
	}
	return changes, nil
}

// rebuildPTRIndex rewrites the ptr_source index from the auto PTRs in recs.
func rebuildPTRIndex(tx *bolt.Tx, recs map[string][]Record) error {
	ib := tx.Bucket(BucketIndexes)
	if ib == nil {
		return nil
	}
	var stale [][]byte
	c := ib.Cursor()
	prefix := []byte("ptr_source:")
	for k, _ := c.Seek(prefix); k != nil && strings.HasPrefix(string(k), string(prefix)); k, _ = c.Next() {
		stale = append(stale, append([]byte(nil), k...))
	}
	for _, k := range stale {
		if err := ib.Delete(k); err != nil {
			return err
		}
	}
	for _, set := range recs {
		for _, r := range set {
			if r.Type == "PTR" && r.AutoManaged && r.SourceRecord != "" {
				loc := fmt.Sprintf("%s:%s:%s", r.Zone, r.Name, r.ID)
				if err := ib.Put([]byte("ptr_source:"+r.SourceRecord), []byte(loc)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// pruneTombstones drops tombstones past retention, or with write false only
// counts them.
func pruneTombstones(tx *bolt.Tx, write bool) (int, error) {
	b := tx.Bucket(BucketRecordTombstones)
	if b == nil {
		return 0, nil
	}
	cutoff := time.Now().Add(-tombstoneRetention)
	var old [][]byte
	b.ForEach(func(k, v []byte) error {
		var t recordTombstone
		if json.Unmarshal(v, &t) == nil && t.DeletedAt.Before(cutoff) {
			old = append(old, append([]byte(nil), k...))
		}
		return nil
	})
	if !write {
		return len(old), nil
	}
	for _, k := range old {
		if err := b.Delete(k); err != nil {
			return 0, err
		}
	}
	return len(old), nil
}

func ptrSource(r *Record) string {
	return fmt.Sprintf("%s:%s:%s:%s", r.Zone, r.Name, r.Type, r.ID)
}

func ptrTarget(name, zone string) string {
	zone = strings.TrimSuffix(zone, ".") + "."
	if name == "@" {
		return zone
	}
	return name + "." + zone
}

func recordIP(r *Record) net.IP {
	switch r.Type {
	case "A":
		var d ARecordData
		if json.Unmarshal(r.Data, &d) == nil {
			return net.ParseIP(d.GetIP())
		}
	case "AAAA":
		var d AAAARecordData
		if json.Unmarshal(r.Data, &d) == nil {
			return net.ParseIP(d.GetIP())
		}
	}
	return nil
}

// RecordStates returns this node's shared record state, sorted by content ID.
func (s *Store) RecordStates() ([]RecordState, error) {
	var states []RecordState
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		states, err = recordStatesTx(tx)
		return err
	})
	return states, err
}

func recordStatesTx(tx *bolt.Tx) ([]RecordState, error) {
	byID := map[string]RecordState{}
	if rb := tx.Bucket(BucketRecords); rb != nil {
		err := rb.ForEach(func(k, v []byte) error {
			var recs []Record
			if json.Unmarshal(v, &recs) != nil {
				return nil
			}
			for i := range recs {
				r := recs[i]
				if !syncable(&r) {
					continue
				}
				id := RecordContentID(r.Zone, r.Name, r.Type, r.Data)
				byID[id] = RecordState{
					ContentID: id, Version: r.UpdatedAt,
					Zone: r.Zone, Name: r.Name, Type: r.Type, Record: &r,
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if tb := tx.Bucket(BucketRecordTombstones); tb != nil {
		tb.ForEach(func(k, v []byte) error {
			var t recordTombstone
			if json.Unmarshal(v, &t) != nil {
				return nil
			}
			id := string(k)
			if live, ok := byID[id]; ok && !t.DeletedAt.After(live.Version) {
				return nil // re-created after it was deleted
			}
			byID[id] = RecordState{
				ContentID: id, Version: t.DeletedAt, Deleted: true,
				Zone: t.Zone, Name: t.Name, Type: t.Type,
			}
			return nil
		})
	}
	states := make([]RecordState, 0, len(byID))
	for _, st := range byID {
		states = append(states, st)
	}
	sort.Slice(states, func(i, j int) bool { return states[i].ContentID < states[j].ContentID })
	return states, nil
}

// RecordDigest summarises the live shared records. Two nodes with the same
// digest serve the same records. Versions and tombstones are left out: they
// only matter for deciding which side wins once a difference is found.
func (s *Store) RecordDigest() (string, error) {
	states, err := s.RecordStates()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, st := range states {
		if st.Deleted {
			continue
		}
		fmt.Fprintf(h, "%s|%s\n", st.ContentID, stateAttrs(st.Record))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// stateKey orders two states with the same version, so both nodes pick the
// same winner.
func stateKey(st *RecordState) string {
	if st.Deleted {
		return "deleted"
	}
	return "live " + stateAttrs(st.Record)
}

// remoteWins reports whether remote should replace local for one content ID.
func remoteWins(local *RecordState, remote *RecordState) bool {
	if local == nil {
		return true
	}
	if local.Deleted && remote.Deleted {
		return remote.Version.After(local.Version)
	}
	if !local.Deleted && !remote.Deleted && stateAttrs(local.Record) == stateAttrs(remote.Record) {
		return false // same record; versions are per node
	}
	if !remote.Version.Equal(local.Version) {
		return remote.Version.After(local.Version)
	}
	return stateKey(remote) > stateKey(local)
}

// MergeRecordStates merges a peer's record state into this node's, keeping
// the newer version of every content ID. It returns the number of records
// created, changed or deleted.
func (s *Store) MergeRecordStates(remote []RecordState) (int, error) {
	changes := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		changes = 0
		localStates, err := recordStatesTx(tx)
		if err != nil {
			return err
		}
		local := make(map[string]*RecordState, len(localStates))
		for i := range localStates {
			local[localStates[i].ContentID] = &localStates[i]
		}

		rb := tx.Bucket(BucketRecords)
		touched := map[string]bool{}
		for i := range remote {
			rs := &remote[i]
			if rs.ContentID == "" || (!rs.Deleted && rs.Record == nil) {
				continue
			}
			ls := local[rs.ContentID]
			if !remoteWins(ls, rs) {
				continue
			}
			zone, err := loadZone(tx, rs.Zone)
			if err != nil {
				return err
			}
			if zone == nil {
				continue // zone not on this node; nothing to put the record in
			}
			key := recordKey(rs.Zone, rs.Name, rs.Type)
			set, err := loadRecords(rb, key)
			if err != nil {
				return err
			}
			idx := -1
			for j := range set {
				if syncable(&set[j]) && RecordContentID(set[j].Zone, set[j].Name, set[j].Type, set[j].Data) == rs.ContentID {
					idx = j
					break
				}
			}

			if rs.Deleted {
				if err := putTombstone(tx, rs.ContentID, rs.Zone, rs.Name, rs.Type, rs.Version); err != nil {
					return err
				}
				if idx < 0 {
					continue // already absent; just remember the delete
				}
				log.Printf("[reconcile] Deleting %s %s %s (deleted on a peer)", rs.Zone, rs.Name, rs.Type)
				old := set[idx]
				set = append(set[:idx], set[idx+1:]...)
				if err := saveRecords(rb, key, set); err != nil {
					return err
				}
				if old.Type == "A" || old.Type == "AAAA" {
					s.deletePTRForRecord(tx, &old)
				}
			} else if idx >= 0 {
				log.Printf("[reconcile] Updating %s %s %s: %s -> %s", rs.Zone, rs.Name, rs.Type,
					stateAttrs(&set[idx]), stateAttrs(rs.Record))
				set[idx].TTL = rs.Record.TTL
				set[idx].Enabled = rs.Record.Enabled
				set[idx].Weight = rs.Record.Weight
				set[idx].ViewID = rs.Record.ViewID
				set[idx].UpdatedAt = rs.Version
				if err := saveRecords(rb, key, set); err != nil {
					return err
				}
			} else {
				log.Printf("[reconcile] Creating %s %s %s (present on a peer)", rs.Zone, rs.Name, rs.Type)
				r := *rs.Record
				r.Zone, r.Name, r.Type = rs.Zone, rs.Name, rs.Type
				r.AutoManaged, r.SourceRecord = false, ""
				r.UpdatedAt = rs.Version
				if r.CreatedAt.IsZero() {
					r.CreatedAt = rs.Version
				}
				if r.ID == "" || idTaken(set, r.ID) {
					r.ID = generateID()
				}
				set = append(set, r)
				if err := saveRecords(rb, key, set); err != nil {
					return err
				}
				if err := clearTombstone(tx, rs.ContentID); err != nil {
					return err
				}
				if r.Type == "A" || r.Type == "AAAA" {
					s.createPTRForRecord(tx, &r, zone)
				}
			}
			changes++
			touched[rs.Zone] = true
		}
		bumpZones(tx, touched)
		return nil
	})
	if err == nil && changes > 0 {
		log.Printf("[reconcile] Merged %d record changes from a peer", changes)
	}
	return changes, err
}

func idTaken(set []Record, id string) bool {
	for _, r := range set {
		if r.ID == id {
			return true
		}
	}
	return false
}
