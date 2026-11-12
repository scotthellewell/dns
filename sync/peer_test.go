package sync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	gosync "sync"
	"testing"
	"time"
)

// testNode is a sync manager served over a real websocket endpoint.
type testNode struct {
	m       *Manager
	srv     *httptest.Server
	mu      gosync.Mutex
	applied map[string]bool
}

func newTestNode(t *testing.T, serverID string) *testNode {
	t.Helper()
	db, cleanup := createTestDB(t)
	t.Cleanup(cleanup)

	n := &testNode{applied: make(map[string]bool)}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.m.HandleWebSocket(w, r)
	}))
	t.Cleanup(n.srv.Close)

	m, err := NewManager(db, &Config{
		Enabled:           true,
		ServerID:          serverID,
		ServerName:        serverID,
		SharedSecret:      "secret",
		ReconnectInterval: 50 * time.Millisecond,
		PingInterval:      time.Second,
		BatchSize:         100,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	m.SetApplyCallback(func(e *OpLogEntry) error {
		n.mu.Lock()
		n.applied[e.EntityID] = true
		n.mu.Unlock()
		return nil
	})
	n.m = m
	return n
}

func (n *testNode) hasApplied(id string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.applied[id]
}

func (n *testNode) peerCount() int {
	n.m.peersMu.RLock()
	defer n.m.peersMu.RUnlock()
	return len(n.m.peers)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Every node dials every other node, so each pair ends up with a connection
// in each direction under the same server ID. Previously the second
// registration overwrote the first and the first's cleanup then deleted the
// survivor, leaving a live connection outside m.peers: it answered pings, so
// the far side looked connected, but no change was ever broadcast over it.
func TestMutualDialKeepsOneWorkingConnection(t *testing.T) {
	a := newTestNode(t, "aaaa")
	b := newTestNode(t, "bbbb")
	a.m.config.Peers = []PeerConfig{{URL: b.srv.URL}}
	b.m.config.Peers = []PeerConfig{{URL: a.srv.URL}}

	if err := a.m.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.m.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.m.Stop)
	t.Cleanup(b.m.Stop)

	waitFor(t, "both nodes to register each other", func() bool {
		return a.peerCount() == 1 && b.peerCount() == 1
	})

	// Let several reconnect intervals pass so any duplicate dials and
	// replacements have played out.
	time.Sleep(500 * time.Millisecond)
	if a.peerCount() != 1 || b.peerCount() != 1 {
		t.Fatalf("peer counts after settling: a=%d b=%d, want 1 each", a.peerCount(), b.peerCount())
	}

	// Both nodes must hold the same connection: the one dialed by the lower ID.
	a.m.peersMu.RLock()
	ap := a.m.peers["bbbb"]
	a.m.peersMu.RUnlock()
	b.m.peersMu.RLock()
	bp := b.m.peers["aaaa"]
	b.m.peersMu.RUnlock()
	if ap == nil || bp == nil {
		t.Fatalf("peers not registered: a->b=%v b->a=%v", ap != nil, bp != nil)
	}
	if !ap.outbound || bp.outbound {
		t.Errorf("want the connection dialed by aaaa on both ends; a outbound=%v b outbound=%v", ap.outbound, bp.outbound)
	}

	if err := a.m.RecordChange(EntityZone, "from-a.example", "", OpCreate, map[string]string{"x": "1"}); err != nil {
		t.Fatal(err)
	}
	if err := b.m.RecordChange(EntityZone, "from-b.example", "", OpCreate, map[string]string{"x": "1"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "b to apply a's change", func() bool { return b.hasApplied("from-a.example") })
	waitFor(t, "a to apply b's change", func() bool { return a.hasApplied("from-b.example") })
}

// A connection whose peer goes silent (half-open TCP) must time out so the
// dialer reconnects, instead of blocking in ReadMessage forever.
func TestSilentPeerTimesOut(t *testing.T) {
	a := newTestNode(t, "aaaa")
	a.m.config.PingInterval = 100 * time.Millisecond

	p := &peerConn{manager: a.m}
	if got := p.readTimeout(); got != 300*time.Millisecond {
		t.Fatalf("readTimeout = %v, want 3 ping intervals", got)
	}
}

// unregisterPeer must not remove a connection that has replaced the caller.
func TestUnregisterKeepsReplacement(t *testing.T) {
	a := newTestNode(t, "aaaa")
	old := &peerConn{serverID: "bbbb", outbound: true}
	repl := &peerConn{serverID: "bbbb", outbound: true}

	a.m.peers["bbbb"] = repl
	a.m.unregisterPeer(old)
	if a.m.peers["bbbb"] != repl {
		t.Fatal("unregistering a replaced connection removed its replacement")
	}
	a.m.unregisterPeer(repl)
	if _, ok := a.m.peers["bbbb"]; ok {
		t.Fatal("unregistering the current connection left it registered")
	}
}

// mapReconciler is a last-writer-wins map: key -> version.
type mapReconciler struct {
	mu   gosync.Mutex
	data map[string]int
}

func (r *mapReconciler) Digest() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, _ := json.Marshal(r.data) // map keys marshal sorted
	return string(b), nil
}

func (r *mapReconciler) State() (json.RawMessage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return json.Marshal(r.data)
}

func (r *mapReconciler) Merge(raw json.RawMessage) (int, error) {
	var in map[string]int
	if err := json.Unmarshal(raw, &in); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for k, v := range in {
		if v > r.data[k] {
			r.data[k] = v
			n++
		}
	}
	return n, nil
}

// Peers whose data differs (here: changes neither side ever logged) converge
// through digest comparison and state exchange.
func TestReconcileConvergesPeers(t *testing.T) {
	a := newTestNode(t, "aaaa")
	b := newTestNode(t, "bbbb")
	ra := &mapReconciler{data: map[string]int{"x": 1, "only-a": 1}}
	rb := &mapReconciler{data: map[string]int{"x": 2, "only-b": 1}}
	for _, n := range []*testNode{a, b} {
		n.m.reconcileInterval = 100 * time.Millisecond
	}
	a.m.SetReconciler(ra)
	b.m.SetReconciler(rb)
	refreshed := make(chan struct{}, 10)
	b.m.SetConfigRefreshCallback(func() { refreshed <- struct{}{} })
	a.m.config.Peers = []PeerConfig{{URL: b.srv.URL}}

	if err := a.m.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.m.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.m.Stop)
	t.Cleanup(b.m.Stop)

	waitFor(t, "digests to match", func() bool {
		da, _ := ra.Digest()
		db, _ := rb.Digest()
		return da == db
	})
	want := `{"only-a":1,"only-b":1,"x":2}`
	if d, _ := ra.Digest(); d != want {
		t.Fatalf("converged to %s, want %s", d, want)
	}
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("config refresh not triggered after merging changes")
	}
}
