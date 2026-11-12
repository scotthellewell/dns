package storage

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestNormalizeRecordName(t *testing.T) {
	tests := []struct{ name, zone, want string }{
		{"www", "example.com", "www"},
		{"www.example.com", "example.com", "www"},
		{"www.example.com.", "example.com", "www"},
		{"WWW.Example.COM", "example.com", "WWW"},
		{"example.com", "example.com", "@"},
		{"example.com.", "example.com.", "@"},
		{"@", "example.com", "@"},
		{"", "example.com", "@"},
		{"_sip._tls.@", "example.com", "_sip._tls"},
		{"_sipfederationtls._tcp.@.example.com", "example.com", "_sipfederationtls._tcp"},
		{"a.b.example.com", "example.com", "a.b"},
		{"www.example.com.example.com", "example.com", "www"},
		{"wwwexample.com", "example.com", "wwwexample.com"},
		{"222.0.30.172.in-addr.arpa", "0.30.172.in-addr.arpa", "222"},
		{"44", "184.148.23.in-addr.arpa", "44"},
	}
	for _, tt := range tests {
		if got := NormalizeRecordName(tt.name, tt.zone); got != tt.want {
			t.Errorf("NormalizeRecordName(%q, %q) = %q, want %q", tt.name, tt.zone, got, tt.want)
		}
	}
}

// newReconcileStore opens a store with a forward zone and its reverse zone.
func newReconcileStore(t *testing.T) *Store {
	t.Helper()
	store, cleanup := setupTestStore(t)
	t.Cleanup(cleanup)
	now := time.Now()
	for _, z := range []*Zone{
		{Name: "example.com", TenantID: MainTenantID, Type: ZoneTypeForward, Status: ZoneStatusActive, Serial: 1, TTL: 3600, CreatedAt: now, UpdatedAt: now},
		{Name: "0.10.in-addr.arpa", TenantID: MainTenantID, Type: ZoneTypeReverse, Subnet: "10.0.0.0/16", Status: ZoneStatusActive, Serial: 1, TTL: 3600, CreatedAt: now, UpdatedAt: now},
	} {
		if err := store.CreateZone(z); err != nil {
			t.Fatalf("CreateZone %s: %v", z.Name, err)
		}
	}
	return store
}

func aRecord(name, ip string) *Record {
	data, _ := json.Marshal(ARecordData{IP: ip})
	return &Record{Zone: "example.com", Name: name, Type: "A", TTL: 300, Enabled: true, Data: data}
}

// putRaw writes a record set directly, bypassing CreateRecord's checks, to
// reproduce data written by older builds.
func putRaw(t *testing.T, s *Store, key string, recs []Record) {
	t.Helper()
	err := s.db.Update(func(tx *bolt.Tx) error {
		data, _ := json.Marshal(recs)
		return tx.Bucket(BucketRecords).Put([]byte(key), data)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func allRecords(t *testing.T, s *Store) map[string][]Record {
	t.Helper()
	out := map[string][]Record{}
	s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(BucketRecords).ForEach(func(k, v []byte) error {
			var recs []Record
			json.Unmarshal(v, &recs)
			out[string(k)] = recs
			return nil
		})
	})
	return out
}

func ptrTargets(t *testing.T, s *Store, name string) []string {
	t.Helper()
	var out []string
	for _, r := range allRecords(t, s)[recordKey("0.10.in-addr.arpa", name, "PTR")] {
		var d PTRRecordData
		json.Unmarshal(r.Data, &d)
		out = append(out, d.Target)
	}
	return out
}

func TestCreateRecordStoresFQDNRelative(t *testing.T) {
	s := newReconcileStore(t)
	if err := s.CreateRecord(aRecord("artifacts.example.com", "10.0.0.44")); err != nil {
		t.Fatal(err)
	}
	recs := allRecords(t, s)
	if len(recs[recordKey("example.com", "artifacts", "A")]) != 1 {
		t.Fatalf("record not stored under the relative name; keys: %v", keysOf(recs))
	}
	if got := ptrTargets(t, s, "44.0"); len(got) != 1 || got[0] != "artifacts.example.com." {
		t.Fatalf("PTR targets = %v, want [artifacts.example.com.]", got)
	}
}

func keysOf(m map[string][]Record) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

func TestRepairRecords(t *testing.T) {
	s := newReconcileStore(t)
	old := time.Date(2026, 2, 8, 0, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	cname := func(id string, enabled bool, at time.Time, name string) Record {
		return Record{ID: id, Zone: "example.com", Name: name, Type: "CNAME", TTL: 3600, Enabled: enabled,
			Data: json.RawMessage(`{"target":"autodiscover.outlook.com"}`), UpdatedAt: at}
	}
	// Three copies of one record, one of them under a fully qualified name.
	putRaw(t, s, "example.com:autodiscover:CNAME", []Record{
		cname("c1", false, old, "autodiscover"),
		cname("c2", true, newer, "autodiscover"),
	})
	putRaw(t, s, "example.com:autodiscover.example.com:CNAME", []Record{
		cname("c3", false, old, "autodiscover.example.com"),
	})
	// An A record under a fully qualified name, with the stale PTR it produced.
	a := *aRecord("web.example.com", "10.0.0.5")
	a.ID = "a1"
	putRaw(t, s, "example.com:web.example.com:A", []Record{a})
	putRaw(t, s, "0.10.in-addr.arpa:5.0:PTR", []Record{{
		ID: "p1", Zone: "0.10.in-addr.arpa", Name: "5.0", Type: "PTR", TTL: 300, Enabled: true,
		Data: json.RawMessage(`{"target":"web.example.com.example.com."}`), AutoManaged: true,
		SourceRecord: "example.com:web.example.com:A:a1",
	}})

	n, err := s.RepairRecords()
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("RepairRecords made no changes")
	}

	recs := allRecords(t, s)
	if _, ok := recs["example.com:autodiscover.example.com:CNAME"]; ok {
		t.Error("fully qualified key still present")
	}
	got := recs["example.com:autodiscover:CNAME"]
	if len(got) != 1 || got[0].ID != "c2" || !got[0].Enabled {
		t.Errorf("autodiscover = %+v, want only the newest copy c2 (enabled)", got)
	}
	if len(recs["example.com:web:A"]) != 1 {
		t.Errorf("A record not renamed; keys: %v", keysOf(recs))
	}
	if got := ptrTargets(t, s, "5.0"); len(got) != 1 || got[0] != "web.example.com." {
		t.Errorf("PTR targets = %v, want [web.example.com.]", got)
	}

	// Idempotent: a second pass finds nothing.
	if n, err := s.RepairRecords(); err != nil || n != 0 {
		t.Errorf("second RepairRecords = %d, %v; want 0, nil", n, err)
	}
}

func mustDigest(t *testing.T, s *Store) string {
	t.Helper()
	d, err := s.RecordDigest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func exchange(t *testing.T, from, to *Store) {
	t.Helper()
	states, err := from.RecordStates()
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through JSON as the wire does.
	raw, _ := json.Marshal(states)
	var decoded []RecordState
	json.Unmarshal(raw, &decoded)
	if _, err := to.MergeRecordStates(decoded); err != nil {
		t.Fatal(err)
	}
}

func TestMergeRecordStatesConverges(t *testing.T) {
	a := newReconcileStore(t)
	b := newReconcileStore(t)

	// Both have shared and to-delete; each has a record the other lacks.
	for _, s := range []*Store{a, b} {
		for _, r := range []*Record{aRecord("shared", "10.0.0.1"), aRecord("gone", "10.0.0.2")} {
			if err := s.CreateRecord(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := a.CreateRecord(aRecord("only-a", "10.0.0.3")); err != nil {
		t.Fatal(err)
	}
	if err := b.CreateRecord(aRecord("only-b", "10.0.0.4")); err != nil {
		t.Fatal(err)
	}

	// a deletes "gone"; b never hears about it.
	time.Sleep(5 * time.Millisecond)
	gone, _ := a.GetRecords("example.com", "gone", "A")
	if err := a.DeleteRecord("example.com", "gone", "A", gone[0].ID); err != nil {
		t.Fatal(err)
	}

	// b disables "shared" later than anything else.
	time.Sleep(5 * time.Millisecond)
	shared, _ := b.GetRecords("example.com", "shared", "A")
	shared[0].Enabled = false
	if err := b.UpdateRecord(&shared[0]); err != nil {
		t.Fatal(err)
	}

	if mustDigest(t, a) == mustDigest(t, b) {
		t.Fatal("digests equal before reconciling")
	}

	// The exchange the protocol does: b sends its state, a merges and
	// replies with its own, b merges.
	exchange(t, b, a)
	exchange(t, a, b)

	if da, db := mustDigest(t, a), mustDigest(t, b); da != db {
		t.Fatalf("digests differ after reconciling:\na=%v\nb=%v", names(t, a), names(t, b))
	}
	for _, s := range []*Store{a, b} {
		if recs, _ := s.GetRecords("example.com", "gone", "A"); len(recs) != 0 {
			t.Error("deleted record came back")
		}
		for _, n := range []string{"only-a", "only-b"} {
			if recs, _ := s.GetRecords("example.com", n, "A"); len(recs) != 1 {
				t.Errorf("%s missing after reconciling", n)
			}
		}
		if recs, _ := s.GetRecords("example.com", "shared", "A"); len(recs) != 1 || recs[0].Enabled {
			t.Errorf("shared = %+v, want the newer disabled version", recs)
		}
		// Merged records get their PTRs; the deleted one's PTR is gone.
		if got := ptrTargets(t, s, "4.0"); len(got) != 1 {
			t.Errorf("PTR for only-b = %v", got)
		}
		if got := ptrTargets(t, s, "2.0"); len(got) != 0 {
			t.Errorf("PTR for deleted record = %v", got)
		}
	}

	// Nothing left to merge.
	if n, _ := a.MergeRecordStates(mustStates(t, b)); n != 0 {
		t.Errorf("second merge changed %d records", n)
	}
}

func mustStates(t *testing.T, s *Store) []RecordState {
	t.Helper()
	st, err := s.RecordStates()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func names(t *testing.T, s *Store) []string {
	var out []string
	for _, st := range mustStates(t, s) {
		out = append(out, fmt.Sprintf("%s deleted=%v", st.ContentID, st.Deleted))
	}
	return out
}

// Deletes from older builds carry a hash of the raw bytes and may carry a
// fully qualified name.
func TestDeleteRecordByLegacyContentID(t *testing.T) {
	s := newReconcileStore(t)
	raw := json.RawMessage(`{"ip":"10.0.0.9","address":"10.0.0.9"}`) // key order differs from canonical
	putRaw(t, s, "example.com:legacy:A", []Record{{ID: "l1", Zone: "example.com", Name: "legacy", Type: "A", TTL: 300, Enabled: true, Data: raw}})
	if dataHash("A", raw) == legacyDataHash(raw) {
		t.Fatal("test data hashes the same both ways")
	}
	id := fmt.Sprintf("example.com:legacy.example.com:A:%s", legacyDataHash(raw))
	if err := s.DeleteRecordByContentID(id); err != nil {
		t.Fatal(err)
	}
	if recs, _ := s.GetRecords("example.com", "legacy", "A"); len(recs) != 0 {
		t.Fatalf("record not deleted: %+v", recs)
	}
	for _, st := range mustStates(t, s) {
		if st.Name == "legacy" && !st.Deleted {
			t.Fatalf("no tombstone: %+v", st)
		}
	}
}

// Zone imports stored addresses under "address", the UI under "ip"; the same
// address is one record either way.
func TestRepairMergesAddressAndIPForms(t *testing.T) {
	s := newReconcileStore(t)
	now := time.Now()
	putRaw(t, s, "example.com:pve1:A", []Record{
		{ID: "x1", Zone: "example.com", Name: "pve1", Type: "A", TTL: 600, Data: json.RawMessage(`{"address":"10.0.0.7"}`), UpdatedAt: now.Add(-time.Hour)},
		{ID: "x2", Zone: "example.com", Name: "pve1", Type: "A", TTL: 600, Enabled: true, Data: json.RawMessage(`{"ip":"10.0.0.7"}`), UpdatedAt: now},
	})
	putRaw(t, s, "example.com:v6:AAAA", []Record{
		{ID: "y1", Zone: "example.com", Name: "v6", Type: "AAAA", TTL: 600, Data: json.RawMessage(`{"address":"2602:FF16:0004:11cb::1"}`), UpdatedAt: now.Add(-time.Hour)},
		{ID: "y2", Zone: "example.com", Name: "v6", Type: "AAAA", TTL: 600, Enabled: true, Data: json.RawMessage(`{"ip":"2602:ff16:4:11cb::1"}`), UpdatedAt: now},
	})
	if _, err := s.RepairRecords(); err != nil {
		t.Fatal(err)
	}
	recs := allRecords(t, s)
	for _, k := range []string{"example.com:pve1:A", "example.com:v6:AAAA"} {
		if got := recs[k]; len(got) != 1 || !got[0].Enabled {
			t.Errorf("%s = %+v, want the one enabled copy", k, got)
		}
	}
}
