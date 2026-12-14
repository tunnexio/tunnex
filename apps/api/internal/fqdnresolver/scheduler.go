package fqdnresolver

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Scheduler owns retries and refresh timing. Resolver is intentionally the only
// transport it accepts: there is no optional net.DefaultResolver path.
type Scheduler struct {
	store             Store
	resolver          Resolver
	now               func() time.Time
	interval, timeout time.Duration
	batch             int
	mayTick           func() bool
	mu                sync.Mutex
	running           bool
}

type SchedulerConfig struct {
	Interval time.Duration
	Timeout  time.Duration
	Batch    int
	MayTick  func() bool
}

func NewScheduler(store Store, resolver Resolver, cfg SchedulerConfig) *Scheduler {
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Batch <= 0 {
		cfg.Batch = 32
	}
	return &Scheduler{store: store, resolver: resolver, now: time.Now, interval: cfg.Interval, timeout: cfg.Timeout, batch: cfg.Batch, mayTick: cfg.MayTick}
}

// Start performs a bounded startup sweep and then bounded periodic/reconnect
// sweeps. A busy scheduler coalesces a signal rather than starting concurrent
// writers; database CAS remains the cross-process protection.
// refreshDeadlineStore is optional so existing storage implementations retain
// their heartbeat behavior. It never dispatches work before Store.Due admits it.
type refreshDeadlineStore interface {
	NextRefreshAt(context.Context) (time.Time, error)
}

const schedulerWakeFloor = 250 * time.Millisecond

func (s *Scheduler) nextWake(ctx context.Context) time.Duration {
	delay := s.interval
	if ctx.Err() != nil || (s.mayTick != nil && !s.mayTick()) {
		return delay
	}
	if store, ok := s.store.(refreshDeadlineStore); ok {
		readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		at, err := store.NextRefreshAt(readCtx)
		cancel()
		if err == nil && !at.IsZero() {
			until := at.Sub(s.now())
			if until < delay {
				delay = until
			}
		}
	}
	if delay < schedulerWakeFloor {
		delay = schedulerWakeFloor
	}
	return delay
}

func (s *Scheduler) Start(ctx context.Context, reconnect <-chan struct{}) {
	s.Tick(ctx)
	go func() {
		timer := time.NewTimer(s.nextWake(ctx))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				s.Tick(ctx)
				timer.Reset(s.nextWake(ctx))
			case _, ok := <-reconnect:
				// A closed reconnect source is a completed notification stream, not
				// a request for an unbounded busy-loop of resolver writes.
				if !ok {
					reconnect = nil
					continue
				}
				s.Tick(ctx)
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(s.nextWake(ctx))
			}
		}
	}()
}

func (s *Scheduler) Tick(ctx context.Context) {
	if s.store == nil || s.resolver == nil {
		return
	}
	if s.mayTick != nil && !s.mayTick() {
		return
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.running = false; s.mu.Unlock() }()
	now := s.now()
	var work []Work
	var err error
	if early, ok := s.store.(interface {
		DueForRefresh(context.Context, time.Time, int, time.Duration) ([]Work, error)
	}); ok {
		work, err = early.DueForRefresh(ctx, now, s.batch, refreshHeadroom(s.interval, s.timeout, s.batch))
	} else {
		work, err = s.store.Due(ctx, now, s.batch)
	}
	if err != nil {
		return
	}
	// A selected gateway has at most two DNS RPCs in flight, and the entire
	// sweep has at most four. Work retains the store's deadline priority.
	type gatewayKey struct{ org, gateway string }
	key := func(w Work) gatewayKey { return gatewayKey{w.OrgID.String(), w.Context.GatewayID} }
	active := map[gatewayKey]int{}
	done := make(chan gatewayKey, 4)
	pending := append([]Work(nil), work...)
	running := 0
	for len(pending) > 0 || running > 0 {
		if ctx.Err() != nil {
			pending = nil
		}
		for running < 4 && len(pending) > 0 {
			if ctx.Err() != nil || (s.mayTick != nil && !s.mayTick()) {
				pending = nil
				break
			}
			index := -1
			for i, w := range pending {
				if active[key(w)] < 2 {
					index = i
					break
				}
			}
			if index < 0 {
				break
			}
			w := pending[index]
			pending = append(pending[:index], pending[index+1:]...)
			k := key(w)
			active[k]++
			running++
			go func() { defer func() { done <- k }(); s.refresh(ctx, s.now(), w) }()
		}
		if running == 0 {
			break
		}
		k := <-done
		active[k]--
		running--
	}
}

func (s *Scheduler) refresh(parent context.Context, now time.Time, w Work) {
	ctx, cancel := context.WithTimeout(parent, s.timeout)
	defer cancel()
	// A fresh lifecycle never reads or republishes last-good state. The store
	// retains it only in closed historical rows for diagnostics.
	var l Lifecycle
	resolver := s.resolver
	if len(w.ResolverConfig.StaticRecords) > 0 && w.ResolverConfig.ResolverKind == "" {
		resolver = resolverFunc(func(ctx context.Context, _ Context, _ string) ([]Response, error) {
			return lookupStatic(ctx, w)
		})
	} else if scoped, ok := s.resolver.(WorkResolver); ok {
		resolver = resolverFunc(func(ctx context.Context, _ Context, _ string) ([]Response, error) {
			return scoped.LookupWork(ctx, w)
		})
	}
	snapshot := l.RefreshWithPolicy(ctx, now, resolver, w.Context, w.Hostname, w.AnswerPolicy)
	if snapshot.Active != nil && len(snapshot.Active.Dropped) > 0 && len(w.ResolverConfig.StaticRecords) > 0 {
		// FQDN-UX-1 D1: a DNS-records generation must equal its fixed records (StaticGenerationMatches), so
		// a partial set could never compile and would fail the snapshot. Any dropped record withdraws all.
		all := append(append([]netip.Addr(nil), snapshot.Active.Addresses...), snapshot.Active.Dropped...)
		snapshot = Snapshot{Withdrawal: &Withdrawal{Cause: WithdrawalOutsideApprovedRanges, At: now}, Failure: ErrOutsideApprovedRanges, Dropped: all}
	}
	if snapshot.Active != nil {
		_ = s.store.Publish(parent, w, *snapshot.Active)
		return
	}
	if snapshot.Withdrawal != nil {
		// FQDN-UX-1 D12 (F2): a timeout or SERVFAIL keeps the last good answers for a bounded grace,
		// when the store supports it. The store decides the bound from the persisted generation and
		// refuses (ErrGraceOver / ErrNoActiveGeneration) when there is nothing left to keep.
		if gs, ok := s.store.(GraceStore); ok && graceEligible(snapshot.Failure) && w.ApplicationIPsecPath == nil {
			_, err := gs.Grace(parent, w, now)
			if err == nil || errors.Is(err, ErrSuperseded) {
				return
			}
			if !errors.Is(err, ErrGraceOver) && !errors.Is(err, ErrNoActiveGeneration) {
				return // transient: the generation stays bounded by its persisted TTL; the next tick retries
			}
		}
		// The persisted failure vocabulary is exactly the D4 decision set. Bad
		// wire answers and an absent transport are resolver failures too, but do
		// not get to extend that durable/public contract.
		cause := d4Cause(snapshot.Withdrawal.Cause)
		if cause == WithdrawalOutsideApprovedRanges {
			if os, ok := s.store.(OutsideRangesStore); ok {
				if err := os.WithdrawOutsideApprovedRanges(parent, w, snapshot.Dropped, now); err != nil && !errors.Is(err, ErrSuperseded) {
					return
				}
				return
			}
		}
		if err := s.store.Withdraw(parent, w, cause, now); err != nil && !errors.Is(err, ErrSuperseded) {
			return
		}
	}
}

// GraceStore is the optional FQDN-UX-1 D12 storage seam. Grace keeps the active generation's answers for
// the bounded grace after a resolver failure at `at`: true when it started or kept a grace. It returns
// ErrGraceOver when the bound has passed and ErrNoActiveGeneration when nothing is active; the scheduler
// then withdraws with the real cause.
type GraceStore interface {
	Grace(ctx context.Context, w Work, at time.Time) (bool, error)
}

// OutsideRangesStore is the optional FQDN-UX-1 D1 storage seam: withdraw with the dropped addresses
// recorded, so the resource can say which answers were refused.
type OutsideRangesStore interface {
	WithdrawOutsideApprovedRanges(ctx context.Context, w Work, dropped []netip.Addr, at time.Time) error
}

type resolverFunc func(context.Context, Context, string) ([]Response, error)

func (f resolverFunc) Lookup(ctx context.Context, selected Context, hostname string) ([]Response, error) {
	return f(ctx, selected, hostname)
}

func d4Cause(c WithdrawalCause) WithdrawalCause {
	if approvedWithdrawalCause(c) {
		return c
	}
	return WithdrawalSERVFAIL
}

// Headroom is scheduling only: original observed TTL, per-lookup timeout and
// publication timestamps never change. More than32 serial jobs or slow commits
// can still exceed capacity; they do not acquire extended freshness authority.
func refreshHeadroom(interval, timeout time.Duration, batch int) time.Duration {
	if batch < 1 {
		batch = 1
	}
	if batch > 32 {
		batch = 32
	}
	if interval >= MaxTTL {
		return MaxTTL
	}
	result := interval
	for i := 0; i < batch; i++ {
		if timeout >= MaxTTL-result {
			return MaxTTL
		}
		result += timeout
	}
	return result
}
