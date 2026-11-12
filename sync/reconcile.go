package sync

import (
	"encoding/json"
	"log"
	"math/rand"
	"time"
)

// Reconciliation is the safety net under the change log. The log only
// carries changes while both ends are connected and the entry is still
// retained, so a node that was offline long enough, or a change lost in
// transit, leaves nodes permanently different. Peers therefore compare a
// digest of their data on connect and every ReconcileInterval; when the
// digests differ they exchange their full state and each merges the other's,
// newest version winning, after which both hold the same data.

// Reconciler supplies and merges the state being reconciled. State must be
// mergeable in any order: merging A into B and then B into A leaves both equal.
type Reconciler interface {
	// Digest summarises local state; equal digests mean equal data.
	Digest() (string, error)
	// State returns the full local state.
	State() (json.RawMessage, error)
	// Merge merges a peer's state into the local state and returns the
	// number of local changes it made.
	Merge(state json.RawMessage) (int, error)
}

// DefaultReconcileInterval is how often connected peers compare digests.
const DefaultReconcileInterval = 5 * time.Minute

// reconcileStartDelay lets the change-log catch-up after connecting finish
// before the first comparison.
const reconcileStartDelay = 15 * time.Second

// DigestPayload announces the sender's digest.
type DigestPayload struct {
	Digest string `json:"digest"`
}

// StatePayload carries the sender's full state. Reply asks the receiver to
// send its own state back after merging, so both ends converge.
type StatePayload struct {
	State json.RawMessage `json:"state"`
	Reply bool            `json:"reply"`
}

// SetReconciler enables reconciliation with peers.
func (m *Manager) SetReconciler(r Reconciler) {
	m.reconciler = r
}

func (m *Manager) reconcileEvery() time.Duration {
	if m.reconcileInterval > 0 {
		return m.reconcileInterval
	}
	return DefaultReconcileInterval
}

// reconcileLoop periodically sends this node's digest to the peer.
func (p *peerConn) reconcileLoop() {
	if p.manager.reconciler == nil {
		return
	}
	interval := p.manager.reconcileEvery()
	delay := reconcileStartDelay
	if delay > interval {
		delay = interval
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(delay):
		}
		p.sendDigest()
		// Jitter so the ends of every connection do not compare in lockstep.
		delay = interval + time.Duration(rand.Int63n(int64(interval)/5+1))
	}
}

func (p *peerConn) sendDigest() {
	digest, err := p.manager.reconciler.Digest()
	if err != nil {
		log.Printf("[reconcile] Computing digest failed: %v", err)
		return
	}
	p.queue(MsgDigest, &DigestPayload{Digest: digest})
}

func (p *peerConn) sendState(reply bool) {
	state, err := p.manager.reconciler.State()
	if err != nil {
		log.Printf("[reconcile] Reading state failed: %v", err)
		return
	}
	p.queue(MsgState, &StatePayload{State: state, Reply: reply})
}

func (p *peerConn) queue(msgType string, payload interface{}) {
	msg, err := NewMessage(msgType, payload)
	if err != nil {
		log.Printf("[reconcile] Building %s message failed: %v", msgType, err)
		return
	}
	select {
	case p.sendChan <- msg:
	case <-p.ctx.Done():
	}
}

func (p *peerConn) handleDigest(payload *DigestPayload) {
	r := p.manager.reconciler
	if r == nil {
		return
	}
	local, err := r.Digest()
	if err != nil {
		log.Printf("[reconcile] Computing digest failed: %v", err)
		return
	}
	if local == payload.Digest {
		return
	}
	log.Printf("[reconcile] Data differs from %s (%s), exchanging state", p.serverName, p.serverID)
	p.sendState(true)
}

func (p *peerConn) handleState(payload *StatePayload) {
	r := p.manager.reconciler
	if r == nil {
		return
	}
	changed, err := r.Merge(payload.State)
	if err != nil {
		log.Printf("[reconcile] Merging state from %s failed: %v", p.serverName, err)
	} else if changed > 0 {
		log.Printf("[reconcile] Merged %d changes from %s (%s)", changed, p.serverName, p.serverID)
		if p.manager.configRefreshCallback != nil {
			p.manager.configRefreshCallback()
		}
	}
	if payload.Reply {
		p.sendState(false)
	}
}

// RefreshConfig runs the config refresh callback, if one is set, so the DNS
// server picks up storage changes made outside the change log.
func (m *Manager) RefreshConfig() {
	if m.configRefreshCallback != nil {
		m.configRefreshCallback()
	}
}
