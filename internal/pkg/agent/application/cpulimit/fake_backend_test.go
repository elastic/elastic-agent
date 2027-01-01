// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"fmt"
	"sync"
)

// fakeBackend is a Backend with one quota. A call can fail or block, and a hook
// replaces the model of its call. Set hooks before Run. They run without the lock.
type fakeBackend struct {
	mu          sync.Mutex
	logicalCPUs int
	active      Quota
	// effective is nil when the effective quota is the active one.
	effective *Quota
	calls     []string
	running   int
	// overlapped is true once two calls ran at the same time.
	overlapped bool

	// The keys are the kinds of call: "cpus", "inspect", "apply" or "unlimited".
	errs    map[string]error
	counts  map[string]int
	blocked map[string]blockedCall

	onLogicalCPUs  func(ctx context.Context) (int, error)
	onInspect      func(ctx context.Context) (Inspection, error)
	onApply        func(ctx context.Context, cpus float64) error
	onSetUnlimited func(ctx context.Context) error
}

type blockedCall struct {
	n       int
	release chan struct{}
	// ignoreCtx is true when the call waits for release also after its context is done.
	ignoreCtx bool
}

func newFakeBackend(logicalCPUs int) *fakeBackend {
	return &fakeBackend{
		logicalCPUs: logicalCPUs, active: quotaNone,
		errs: map[string]error{}, counts: map[string]int{}, blocked: map[string]blockedCall{},
	}
}

// fail makes the calls of kind return err and change nothing. A nil err ends the failures.
func (f *fakeBackend) fail(kind string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[kind] = err
}

// block makes the nth call of kind from now wait until release is called or its context is done.
func (f *fakeBackend) block(kind string, n int) (release func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan struct{})
	f.blocked[kind] = blockedCall{n: f.counts[kind] + n, release: ch}
	return func() { close(ch) }
}

// hang makes the nth call of kind from now wait until release is called, also after its context is done. The call
// then runs as usual.
func (f *fakeBackend) hang(kind string, n int) (release func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ch := make(chan struct{})
	f.blocked[kind] = blockedCall{n: f.counts[kind] + n, release: ch, ignoreCtx: true}
	return func() { close(ch) }
}

// enter records a call of kind and returns its failure. Each call runs leave when it returns.
func (f *fakeBackend) enter(ctx context.Context, kind, call string) error {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.running++
	f.overlapped = f.overlapped || f.running > 1
	f.counts[kind]++
	b, ok := f.blocked[kind]
	ok = ok && b.n == f.counts[kind]
	f.mu.Unlock()
	switch {
	case ok && b.ignoreCtx:
		<-b.release
	case ctx.Err() != nil:
		return ctx.Err()
	case ok:
		select {
		case <-b.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.errs[kind]
}

func (f *fakeBackend) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running--
}

func (f *fakeBackend) callsOverlapped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.overlapped
}

// takeCalls returns the calls recorded since the last takeCalls.
func (f *fakeBackend) takeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func (f *fakeBackend) setActive(q Quota) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = q
}

func (f *fakeBackend) setEffective(q Quota) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.effective = &q
}

func (f *fakeBackend) setLogicalCPUs(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logicalCPUs = n
}

func (f *fakeBackend) activeQuota() Quota {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

func (f *fakeBackend) LogicalCPUs(ctx context.Context) (int, error) {
	defer f.leave()
	if err := f.enter(ctx, "cpus", "cpus"); err != nil {
		return 0, err
	}
	if f.onLogicalCPUs != nil {
		return f.onLogicalCPUs(ctx)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logicalCPUs, nil
}

func (f *fakeBackend) Inspect(ctx context.Context) (Inspection, error) {
	defer f.leave()
	if err := f.enter(ctx, "inspect", "inspect"); err != nil {
		return Inspection{}, err
	}
	if f.onInspect != nil {
		return f.onInspect(ctx)
	}
	return f.model(), nil
}

func (f *fakeBackend) model() Inspection {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.effective != nil {
		return Inspection{Active: f.active, Effective: *f.effective}
	}
	return Inspection{Active: f.active, Effective: f.active}
}

func (f *fakeBackend) Apply(ctx context.Context, cpus float64) error {
	defer f.leave()
	if err := f.enter(ctx, "apply", fmt.Sprintf("apply %.4g", cpus)); err != nil {
		return err
	}
	if f.onApply != nil {
		return f.onApply(ctx, cpus)
	}
	f.setActive(quotaSet(cpus))
	return nil
}

func (f *fakeBackend) SetUnlimited(ctx context.Context) error {
	defer f.leave()
	if err := f.enter(ctx, "unlimited", "unlimited"); err != nil {
		return err
	}
	if f.onSetUnlimited != nil {
		return f.onSetUnlimited(ctx)
	}
	f.setActive(quotaNone)
	return nil
}

// Close models a backend that removes the collectors' group: no quota is left.
func (f *fakeBackend) Close(ctx context.Context) error {
	defer f.leave()
	if err := f.enter(ctx, "close", "close"); err != nil {
		return err
	}
	f.setActive(quotaNone)
	return nil
}

func quotaSet(cpus float64) Quota {
	return Quota{Kind: QuotaSet, CPUs: cpus}
}
