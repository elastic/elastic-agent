// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/limits"
)

const testLogicalCPUs = 8

var (
	errBackend   = errors.New("backend failure")
	errNoSystemd = fmt.Errorf("probe: %w", &UnsupportedError{Reason: "no systemd"})
	quotaNone    = Quota{Kind: QuotaNone}
	limitOff     = limits.CPULimit{}
	// checkPass is the calls of a pass that finds the right quota.
	checkPass = []string{"cpus", "inspect"}
	// disabled is the snapshot with the limit off and no quota to remove.
	disabled = Snapshot{State: StateDisabled}
)

// TestControllerTimes checks the literal values of the time constants that other tests use.
func TestControllerTimes(t *testing.T) {
	t.Run("an applied limit is checked again after one minute", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			require.Equal(t, checkPass, callsAfter(t, f, time.Minute))
		})
	})
	t.Run("a failure is retried after 5, 10, 20, 40 and then every 60 seconds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("cpus", errBackend)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			for _, seconds := range []int{5, 10, 20, 40, 60, 60} {
				require.Equal(t, []string{"cpus"}, callsAfter(t, f, time.Duration(seconds)*time.Second))
			}
		})
	})
	t.Run("a backend call is stopped after 30 seconds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.block("cpus", 1)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			time.Sleep(30*time.Second - time.Millisecond)
			synctest.Wait()
			require.Equal(t, StatePending, c.Snapshot().State)
			time.Sleep(time.Millisecond)
			synctest.Wait()
			require.Equal(t, StateDegraded, c.Snapshot().State)
		})
	})
}

func TestControllerBeforeFirstSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)

		synctest.Wait()
		requireSnapshot(t, disabled, false, c.Snapshot())
		require.False(t, isClosed(c.Initialized()))
		stop()
		require.Empty(t, f.takeCalls())
	})
}

// TestControllerPass checks the first pass for a limit of 50%, and when the next pass runs.
func TestControllerPass(t *testing.T) {
	errApply := errors.New("apply failure")
	cases := []struct {
		name      string
		setup     func(f *fakeBackend)
		wantCalls []string
		// want is the snapshot without Configured.
		want Snapshot
		// wantErrIs are the errors that Err wraps.
		wantErrIs []error
	}{
		{name: "applies the limit", wantCalls: applyPass(4), want: applied(t, 50)},
		{
			name:      "a lower effective quota is only shown",
			setup:     func(f *fakeBackend) { f.setEffective(quotaSet(2)) },
			wantCalls: applyPass(4),
			want:      Snapshot{State: StateApplied, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(2)},
		},
		{
			name:      "an invalid effective quota is unknown",
			setup:     func(f *fakeBackend) { f.setEffective(quotaSet(math.NaN())) },
			wantCalls: applyPass(4),
			want:      Snapshot{State: StateApplied, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(4)},
		},
		{
			name: "CPU count fails", setup: failing("cpus", errBackend), wantCalls: []string{"cpus"},
			want: Snapshot{State: StateDegraded}, wantErrIs: []error{errBackend},
		},
		{
			name: "CPU count is zero", setup: func(f *fakeBackend) { f.setLogicalCPUs(0) }, wantCalls: []string{"cpus"},
			want: Snapshot{State: StateDegraded},
		},
		{
			name: "CPU count is negative", setup: func(f *fakeBackend) { f.setLogicalCPUs(-1) }, wantCalls: []string{"cpus"},
			want: Snapshot{State: StateDegraded},
		},
		{
			name: "CPU count unsupported", setup: failing("cpus", errNoSystemd), wantCalls: []string{"cpus"},
			want: Snapshot{State: StateUnsupported, Reason: "no systemd"},
		},
		{
			name: "check fails", setup: failing("inspect", errBackend), wantCalls: checkPass,
			want: Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4}, wantErrIs: []error{errBackend},
		},
		{
			name: "check finds an invalid quota", setup: func(f *fakeBackend) { f.setActive(quotaSet(math.NaN())) }, wantCalls: checkPass,
			want: Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4},
		},
		{
			name: "check unsupported", setup: failing("inspect", errNoSystemd), wantCalls: checkPass,
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
		{
			name: "Apply sets a wrong quota", setup: applyThen(quotaSet(3), nil, nil), wantCalls: applyPass(4),
			want: Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(3), EffectiveQuota: quotaSet(3)},
		},
		{
			name: "Apply fails but sets the quota", setup: applyThen(quotaSet(4), errApply, nil), wantCalls: applyPass(4),
			want: applied(t, 50),
		},
		{
			name: "Apply fails", setup: applyThen(quotaNone, errApply, nil), wantCalls: applyPass(4),
			want:      Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaNone, EffectiveQuota: quotaNone},
			wantErrIs: []error{errApply},
		},
		{
			name: "check after Apply fails", setup: applyThen(quotaSet(4), nil, errBackend), wantCalls: applyPass(4),
			want: Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4}, wantErrIs: []error{errBackend},
		},
		{
			name: "Apply and the check after it fail", setup: applyThen(quotaNone, errApply, errBackend), wantCalls: applyPass(4),
			want:      Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4},
			wantErrIs: []error{errApply, errBackend},
		},
		{
			name: "Apply sets a quota close to the target", setup: applyThen(quotaSet(4.01), nil, nil), wantCalls: applyPass(4),
			want: Snapshot{State: StateApplied, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(4.01), EffectiveQuota: quotaSet(4.01)},
		},
		{
			// Half a percent of the target of 4 CPUs is 0.02 CPUs.
			name: "Apply sets a quota just outside the tolerance", setup: applyThen(quotaSet(4.03), nil, nil), wantCalls: applyPass(4),
			want: Snapshot{State: StateDegraded, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(4.03), EffectiveQuota: quotaSet(4.03)},
		},
		{
			name: "Apply unsupported", setup: failing("apply", errNoSystemd), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaNone, EffectiveQuota: quotaNone, Reason: "no systemd"},
		},
		{
			name: "Apply unsupported without a reason", setup: failing("apply", &UnsupportedError{}), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaNone, EffectiveQuota: quotaNone, Reason: "no reason given"},
		},
		{
			// The check after Apply decides, not the Apply error.
			name:      "Apply unsupported and the check after it finds the quota",
			setup:     applyThen(quotaSet(4), errNoSystemd, nil),
			wantCalls: applyPass(4),
			want:      applied(t, 50),
		},
		{
			name: "Apply unsupported and the check after it finds a wrong quota", setup: applyThen(quotaSet(3), errNoSystemd, nil), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(3), EffectiveQuota: quotaSet(3), Reason: "no systemd"},
		},
		{
			name: "check after Apply unsupported", setup: applyThen(quotaSet(4), nil, errNoSystemd), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
		{
			name: "Apply and the check after it unsupported", setup: applyThen(quotaNone, errNoSystemd, errNoSystemd), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
		{
			name: "Apply fails and the check after it unsupported", setup: applyThen(quotaNone, errApply, errNoSystemd), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
		{
			name: "Apply unsupported and the check after it fails", setup: applyThen(quotaNone, errNoSystemd, errBackend), wantCalls: applyPass(4),
			want: Snapshot{State: StateUnsupported, LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, tc.wantCalls, f.takeCalls())
				want := tc.want
				want.Configured = cpuLimit(t, 50)
				requireSnapshot(t, want, want.State == StateDegraded, c.Snapshot())
				for _, err := range tc.wantErrIs {
					require.ErrorIs(t, c.Snapshot().Err, err)
				}
				requireLastUpdate(t, c)
				require.Equal(t, want.State != StateDegraded, isClosed(c.Initialized()), "Initialized is closed unless the state is degraded")

				switch want.State {
				case StateApplied:
					require.Equal(t, checkPass, callsAfter(t, f, recheckInterval), "the recheck only checks")
				case StateDegraded:
					require.NotEmpty(t, callsAfter(t, f, retryMinDelay), "the pass is retried")
				default:
					requireIdle(t, c, f)
				}
			})
		})
	}
}

func TestControllerWritesOnlyWhenNeeded(t *testing.T) {
	cases := []struct {
		name        string
		logicalCPUs int
		percent     int
		active      Quota
		wantCalls   []string
		wantQuota   Quota
	}{
		{name: "exact", logicalCPUs: 8, percent: 50, active: quotaSet(4), wantCalls: checkPass, wantQuota: quotaSet(4)},
		{
			// Above 32 CPUs the floor of 1.6 CPUs is not a whole percent of the host.
			name: "a quota outside the tolerance, to the floor", logicalCPUs: 100, percent: 1, active: quotaSet(2), wantCalls: applyPass(1.6),
			wantQuota: quotaSet(1.6),
		},
		{name: "floor", logicalCPUs: 4, percent: 1, active: quotaSet(0.2), wantCalls: checkPass, wantQuota: quotaSet(0.2)},
		{name: "no quota", logicalCPUs: 8, percent: 50, active: quotaNone, wantCalls: applyPass(4), wantQuota: quotaSet(4)},
		{
			// Half a percent of the target of 25 CPUs is 0.125 CPUs, so a quota of 25.125 CPUs is not the target.
			name: "the edge of the tolerance", logicalCPUs: 50, percent: 50, active: quotaSet(25.125), wantCalls: applyPass(25),
			wantQuota: quotaSet(25),
		},
		{
			name: "a limit of 100% is still a quota", logicalCPUs: 8, percent: 100, active: quotaSet(4), wantCalls: applyPass(8),
			wantQuota: quotaSet(8),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(tc.logicalCPUs)
				f.setActive(tc.active)
				c, _ := start(t, f)

				c.Set(cpuLimit(t, tc.percent))
				synctest.Wait()
				require.Equal(t, tc.wantCalls, f.takeCalls())
				s := c.Snapshot()
				require.Equal(t, StateApplied, s.State)
				require.Equal(t, tc.wantQuota, s.ActiveQuota)
				require.Equal(t, tc.wantQuota.CPUs, s.TargetCPUs)
				require.Equal(t, tc.logicalCPUs, s.LogicalCPUs)
			})
		})
	}
}

// TestControllerRequestChangesDuringPass checks a request change while a backend call blocks.
func TestControllerRequestChangesDuringPass(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// The nth call of kind blocks.
		kind string
		n    int
		// before are set one by one, each after its pass ends or blocks. then are set while the call blocks. 0 is limit
		// off.
		before, then []int
		wantCalls    []string
		wantQuota    Quota
	}{
		{
			name: "CPU count blocks", kind: "cpus", n: 1, before: []int{50}, then: []int{25},
			wantCalls: slices.Concat([]string{"cpus"}, applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			name: "first check blocks, then limit off", kind: "inspect", n: 1, before: []int{50}, then: []int{0},
			setup:     func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			wantCalls: []string{"cpus", "inspect", "remove"}, wantQuota: quotaNone,
		},
		{
			name: "same-value Set while the first check blocks", kind: "inspect", n: 1, before: []int{50}, then: []int{50},
			// A same-value Set does not make the running pass stale.
			wantCalls: slices.Concat(applyPass(4), checkPass), wantQuota: quotaSet(4),
		},
		{
			name: "Apply blocks", kind: "apply", n: 1, before: []int{50}, then: []int{25, 75},
			wantCalls: slices.Concat([]string{"cpus", "inspect", "apply 4"}, applyPass(6)), wantQuota: quotaSet(6),
		},
		{
			name: "Apply blocks, then limit off", kind: "apply", n: 1, before: []int{50}, then: []int{0},
			wantCalls: []string{"cpus", "inspect", "apply 4", "remove"}, wantQuota: quotaNone,
		},
		{
			name: "check after Apply blocks", kind: "inspect", n: 2, before: []int{50}, then: []int{25},
			wantCalls: slices.Concat(applyPass(4), applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			name: "Remove blocks, then a new limit", kind: "remove", n: 1, before: []int{50, 0}, then: []int{25},
			wantCalls: slices.Concat(applyPass(4), []string{"remove"}, applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			// The blocked Remove succeeds with the limit off, so the last pass has nothing to remove.
			name: "Remove blocks, then limit on and off", kind: "remove", n: 1, before: []int{50, 0}, then: []int{50, 0},
			wantCalls: slices.Concat(applyPass(4), []string{"remove"}), wantQuota: quotaNone,
		},
		{
			name: "unsupported check blocks, then limit off", kind: "inspect", n: 1, before: []int{50}, then: []int{0},
			setup:     failing("inspect", errNoSystemd),
			wantCalls: []string{"cpus", "inspect", "remove"}, wantQuota: quotaNone,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				release := f.block(tc.kind, tc.n)
				c, _ := start(t, f)

				for _, percent := range tc.before {
					c.Set(cpuLimit(t, percent))
					synctest.Wait()
				}
				for _, percent := range tc.then {
					c.Set(cpuLimit(t, percent))
				}
				synctest.Wait()
				require.Equal(t, StatePending, c.Snapshot().State)

				release()
				synctest.Wait()
				require.Equal(t, tc.wantCalls, f.takeCalls())
				last := tc.then[len(tc.then)-1]
				want := disabled
				if last > 0 {
					want = applied(t, last)
				}
				requireSnapshot(t, want, false, c.Snapshot())
				requireLastUpdate(t, c)
				require.Equal(t, tc.wantQuota, f.activeQuota())
				if last == 0 {
					requireIdle(t, c, f)
				}
			})
		})
	}
}

func TestControllerStalePassDoesNotPublish(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		releaseCheck := f.block("inspect", 2)
		releaseCount := f.block("cpus", 2)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		c.Set(cpuLimit(t, 25))
		require.Equal(t, cpuLimit(t, 25), requireUpdate(t, c).Configured)
		releaseCheck()
		synctest.Wait()
		require.Equal(t, slices.Concat(applyPass(4), []string{"cpus"}), f.takeCalls())
		require.Empty(t, c.Updates(), "the stale pass must not publish")
		requireSnapshot(t, Snapshot{State: StatePending, Configured: cpuLimit(t, 25)}, false, c.Snapshot())

		releaseCount()
		synctest.Wait()
		requireSnapshot(t, applied(t, 25), false, c.Snapshot())
	})
}

func TestControllerRetry(t *testing.T) {
	t.Run("a success resets the delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("apply", errBackend)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			requireSnapshot(t, Snapshot{
				State: StateDegraded, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaNone,
				EffectiveQuota: quotaNone,
			}, true, c.Snapshot())
			require.ErrorIs(t, c.Snapshot().Err, errBackend)
			require.False(t, isClosed(c.Initialized()))
			require.Equal(t, applyPass(4), callsAfter(t, f, retryMinDelay))
			f.fail("apply", nil)
			require.Equal(t, applyPass(4), callsAfter(t, f, 2*retryMinDelay))
			requireSnapshot(t, applied(t, 50), false, c.Snapshot())
			require.True(t, isClosed(c.Initialized()))
			require.Equal(t, checkPass, callsAfter(t, f, recheckInterval))

			f.fail("apply", errBackend)
			f.setActive(quotaNone)
			require.Equal(t, applyPass(4), callsAfter(t, f, recheckInterval))
			require.Equal(t, StateDegraded, c.Snapshot().State)
			require.Equal(t, applyPass(4), callsAfter(t, f, retryMinDelay))
		})
	})
	t.Run("a changed request resets the delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("cpus", errBackend)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, []string{"cpus"}, f.takeCalls())
			require.Equal(t, []string{"cpus"}, callsAfter(t, f, retryMinDelay))
			require.Equal(t, []string{"cpus"}, callsAfter(t, f, 2*retryMinDelay))

			release := f.block("cpus", 1)
			c.Set(cpuLimit(t, 25))
			synctest.Wait()
			requireSnapshot(t, Snapshot{State: StateDegraded, Configured: cpuLimit(t, 25)}, true, c.Snapshot())
			release()
			synctest.Wait()
			require.Equal(t, []string{"cpus"}, f.takeCalls())
			require.Equal(t, []string{"cpus"}, callsAfter(t, f, retryMinDelay))
		})
	})
	t.Run("a same-value Set runs a pass at once and does not reset the delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("apply", errBackend)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			time.Sleep(retryMinDelay / 2)
			release := f.block("cpus", 1)
			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StateDegraded, c.Snapshot().State, "the same value keeps the failure while its pass runs")
			release()
			synctest.Wait()
			require.Equal(t, applyPass(4), f.takeCalls())
			require.Equal(t, applyPass(4), callsAfter(t, f, 2*retryMinDelay))
			require.Equal(t, StateDegraded, c.Snapshot().State)
		})
	})
	t.Run("a failed removal", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			f.fail("remove", errBackend)
			c.Set(limitOff)
			synctest.Wait()
			require.Equal(t, []string{"remove"}, f.takeCalls())
			requireSnapshot(t, Snapshot{State: StateDegraded}, true, c.Snapshot())
			require.ErrorIs(t, c.Snapshot().Err, errBackend)
			require.Equal(t, []string{"remove"}, callsAfter(t, f, retryMinDelay))
			f.fail("remove", nil)
			require.Equal(t, []string{"remove"}, callsAfter(t, f, 2*retryMinDelay))
			requireSnapshot(t, disabled, false, c.Snapshot())
			requireLastUpdate(t, c)
			require.Equal(t, quotaNone, f.activeQuota())
			requireIdle(t, c, f)
		})
	})
}

// TestControllerNewRequestKeepsFailure checks that a failure stays shown until the pass for a new request records its
// result.
func TestControllerNewRequestKeepsFailure(t *testing.T) {
	cases := []struct {
		name string
		// next is the new request. 0 is limit off. block is the call of its pass that blocks.
		next  int
		block string
		want  Snapshot
	}{
		{name: "a new limit", next: 25, block: "cpus", want: applied(t, 25)},
		{name: "the limit off", next: 0, block: "remove", want: disabled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				f.fail("apply", errBackend)
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, StateDegraded, c.Snapshot().State)

				f.fail("apply", nil)
				release := f.block(tc.block, 1)
				c.Set(cpuLimit(t, tc.next))
				synctest.Wait()
				s := c.Snapshot()
				require.Equal(t, StateDegraded, s.State)
				require.ErrorIs(t, s.Err, errBackend)
				require.Equal(t, cpuLimit(t, tc.next), s.Configured)
				requireLastUpdate(t, c)

				release()
				synctest.Wait()
				requireSnapshot(t, tc.want, false, c.Snapshot())
			})
		})
	}
}

// TestControllerRecheck checks the rechecks after the host changes.
func TestControllerRecheck(t *testing.T) {
	cases := []struct {
		name      string
		change    func(f *fakeBackend)
		wantCalls []string
		want      Snapshot
		// wantNext is the calls of the recheck after that, or nil when no recheck runs.
		wantNext []string
	}{
		{name: "nothing changed", change: func(*fakeBackend) {}, wantCalls: checkPass, want: applied(t, 50), wantNext: checkPass},
		{
			name: "the logical CPU count changed", change: func(f *fakeBackend) { f.setLogicalCPUs(4) }, wantCalls: applyPass(2),
			want: Snapshot{
				State: StateApplied, Configured: cpuLimit(t, 50), LogicalCPUs: 4, TargetCPUs: 2, ActiveQuota: quotaSet(2),
				EffectiveQuota: quotaSet(2),
			},
			wantNext: checkPass,
		},
		{
			name: "only the effective quota changed", change: func(f *fakeBackend) { f.setEffective(quotaSet(3)) }, wantCalls: checkPass,
			want: Snapshot{
				State: StateApplied, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaSet(4),
				EffectiveQuota: quotaSet(3),
			},
			wantNext: checkPass,
		},
		{
			name: "the host became unsupported", change: func(f *fakeBackend) { f.fail("inspect", errNoSystemd) }, wantCalls: checkPass,
			want: Snapshot{State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.takeCalls()
				requireLastUpdate(t, c)

				tc.change(f)
				require.Equal(t, tc.wantCalls, callsAfter(t, f, recheckInterval))
				requireSnapshot(t, tc.want, false, c.Snapshot())
				requireLastUpdate(t, c)
				if tc.wantNext != nil {
					require.Equal(t, tc.wantNext, callsAfter(t, f, recheckInterval))
				} else {
					requireIdle(t, c, f)
				}
			})
		})
	}
}

// TestControllerChangePending checks the snapshot while a pass changes the quota.
func TestControllerChangePending(t *testing.T) {
	cases := []struct {
		name    string
		trigger func(t *testing.T, f *fakeBackend, c *Controller)
		// next is the limit that the pass applies.
		next int
	}{
		{
			name: "a recheck finds a changed quota",
			trigger: func(t *testing.T, f *fakeBackend, c *Controller) {
				f.setActive(quotaSet(6))
				time.Sleep(recheckInterval)
			},
			next: 50,
		},
		{
			name: "a same-value Set finds a changed quota",
			trigger: func(t *testing.T, f *fakeBackend, c *Controller) {
				f.setActive(quotaSet(6))
				c.Set(cpuLimit(t, 50))
			},
			next: 50,
		},
		{
			name:    "a new limit",
			trigger: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 25)) },
			next:    25,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				release := f.block("apply", 2)
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.takeCalls()
				requireLastUpdate(t, c)

				tc.trigger(t, f, c)
				synctest.Wait()
				cpus := float64(testLogicalCPUs*tc.next) / 100
				requireSnapshot(t, Snapshot{
					State: StatePending, Configured: cpuLimit(t, tc.next), LogicalCPUs: testLogicalCPUs, TargetCPUs: cpus, ActiveQuota: quotaSet(4),
					EffectiveQuota: quotaSet(4),
				}, false, c.Snapshot())
				requireLastUpdate(t, c)

				release()
				synctest.Wait()
				require.Equal(t, applyPass(cpus), f.takeCalls())
				requireSnapshot(t, applied(t, tc.next), false, c.Snapshot())
				requireLastUpdate(t, c)
			})
		})
	}
}

// TestControllerLimitOffRemovesQuota checks that turning the limit off after a limit was requested sets the quota to
// unlimited once, whatever the passes for the limit found.
func TestControllerLimitOffRemovesQuota(t *testing.T) {
	cases := []struct {
		name      string
		setup     func(f *fakeBackend)
		passCalls []string
		afterPass func(f *fakeBackend)
		// measured is the quota that the last pass for the limit read.
		measured Quota
		// failed is true when the last pass for the limit failed.
		failed bool
	}{
		{name: "a quota it set", passCalls: applyPass(4), measured: quotaSet(4)},
		{
			name:      "a matching quota found",
			setup:     func(f *fakeBackend) { f.setActive(quotaSet(4)) },
			passCalls: checkPass,
			measured:  quotaSet(4),
		},
		{
			name:      "a quota changed after it was applied",
			passCalls: applyPass(4),
			afterPass: func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			measured:  quotaSet(4),
		},
		{
			name:      "after a failed Apply",
			setup:     failing("apply", errBackend),
			passCalls: applyPass(4),
			measured:  quotaNone,
			failed:    true,
		},
		{
			name:      "the CPU count was never read",
			setup:     failing("cpus", errBackend),
			passCalls: []string{"cpus"},
			measured:  Quota{},
			failed:    true,
		},
		{
			name:      "after a failed CPU count on a recheck",
			passCalls: applyPass(4),
			afterPass: func(f *fakeBackend) {
				f.fail("cpus", errBackend)
				time.Sleep(recheckInterval)
				synctest.Wait()
			},
			measured: Quota{},
			failed:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, tc.passCalls, f.takeCalls())
				if tc.afterPass != nil {
					tc.afterPass(f)
				}
				f.takeCalls()
				release := f.block("remove", 1)
				c.Set(limitOff)
				synctest.Wait()
				// A failure stays shown until the removal ends.
				want := Snapshot{State: StatePending, ActiveQuota: tc.measured, EffectiveQuota: tc.measured}
				if tc.failed {
					want.State = StateDegraded
				}
				requireSnapshot(t, want, tc.failed, c.Snapshot())
				release()
				synctest.Wait()
				require.Equal(t, []string{"remove"}, f.takeCalls())
				requireSnapshot(t, disabled, false, c.Snapshot())
				requireLastUpdate(t, c)
				require.Equal(t, quotaNone, f.activeQuota())
				requireIdle(t, c, f)
			})
		})
	}
}

// TestControllerLimitOffAfterUnsupported checks that turning the limit off on an unsupported host calls Remove once,
// and that an unsupported Remove ends disabled.
func TestControllerLimitOffAfterUnsupported(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// recheck is true when the host becomes unsupported after the limit was applied.
		recheck bool
	}{
		{name: "CPU count unsupported", setup: failing("cpus", errNoSystemd)},
		{name: "check unsupported", setup: failing("inspect", errNoSystemd)},
		{name: "Apply unsupported", setup: failing("apply", errNoSystemd)},
		{name: "check after Apply unsupported", setup: applyThen(quotaNone, nil, errNoSystemd)},
		{name: "a recheck finds the host unsupported", setup: func(*fakeBackend) {}, recheck: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				tc.setup(f)
				c, _ := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				if tc.recheck {
					for _, kind := range []string{"cpus", "inspect", "apply"} {
						f.fail(kind, errNoSystemd)
					}
					time.Sleep(recheckInterval)
					synctest.Wait()
				}
				require.Equal(t, StateUnsupported, c.Snapshot().State)
				f.takeCalls()
				f.fail("remove", errNoSystemd)
				c.Set(limitOff)
				synctest.Wait()
				require.Equal(t, []string{"remove"}, f.takeCalls())
				requireSnapshot(t, disabled, false, c.Snapshot())
				requireLastUpdate(t, c)
				requireIdle(t, c, f)
			})
		})
	}
}

// TestControllerLimitOffDuringFirstPass checks the snapshots when the limit goes off during the first pass for a limit.
func TestControllerLimitOffDuringFirstPass(t *testing.T) {
	pending := Snapshot{State: StatePending}
	t.Run("during the CPU count, the quota is set to unlimited after the call returns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.setActive(quotaSet(2))
			release := f.block("cpus", 1)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(limitOff)
			requireSnapshot(t, pending, false, requireUpdate(t, c))

			release()
			synctest.Wait()
			require.Equal(t, []string{"cpus", "remove"}, f.takeCalls())
			requireSnapshot(t, disabled, false, c.Snapshot())
			requireLastUpdate(t, c)
			require.Equal(t, quotaNone, f.activeQuota())
			requireIdle(t, c, f)
		})
	})
	t.Run("during Apply, the quota is set to unlimited after Apply returns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			releaseApply := f.block("apply", 1)
			releaseRemove := f.block("remove", 1)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(limitOff)
			requireSnapshot(t, pending, false, requireUpdate(t, c))

			releaseApply()
			synctest.Wait()
			require.Equal(t, []string{"cpus", "inspect", "apply 4", "remove"}, f.takeCalls())
			requireSnapshot(t, pending, false, requireUpdate(t, c))

			releaseRemove()
			synctest.Wait()
			requireSnapshot(t, disabled, false, c.Snapshot())
			requireLastUpdate(t, c)
			require.Equal(t, quotaNone, f.activeQuota())
			requireIdle(t, c, f)
		})
	})
	t.Run("Run stops during Apply, and Updates matches Snapshot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.block("apply", 1)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(limitOff)
			requireSnapshot(t, pending, false, requireUpdate(t, c))

			stop()
			requireSnapshot(t, pending, false, c.Snapshot())
			require.Equal(t, []string{"cpus", "inspect", "apply 4"}, f.takeCalls())
			require.Empty(t, c.Updates())
		})
	})
}

func TestControllerLimitOnAfterOff(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// steps run before the limit of next is set.
		steps       func(t *testing.T, f *fakeBackend, c *Controller)
		next        int
		wantPending Snapshot
		wantCalls   []string
		want        Snapshot
	}{
		{
			name:  "the limit was off from the start",
			setup: func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(limitOff) },
			next:  50,
			// The CPU count was never read, so the target is unknown.
			wantPending: Snapshot{State: StatePending, Configured: cpuLimit(t, 50)},
			wantCalls:   applyPass(4),
			want:        applied(t, 50),
		},
		{
			name: "after a failed removal",
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.fail("remove", errBackend)
				c.Set(limitOff)
				synctest.Wait()
				require.Equal(t, StateDegraded, c.Snapshot().State)
			},
			next: 50,
			// The failed removal stays shown until the pass for the new limit ends.
			wantPending: Snapshot{State: StateDegraded, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4},
			wantCalls:   checkPass,
			want:        applied(t, 50),
		},
		{
			name: "after a removal, the old quota is not shown",
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				c.Set(limitOff)
				synctest.Wait()
				f.fail("cpus", errBackend)
			},
			next: 25,
			// The target uses the CPU count read before.
			wantPending: Snapshot{State: StatePending, Configured: cpuLimit(t, 25), LogicalCPUs: testLogicalCPUs, TargetCPUs: 2},
			wantCalls:   []string{"cpus"},
			want:        Snapshot{State: StateDegraded, Configured: cpuLimit(t, 25), LogicalCPUs: testLogicalCPUs, TargetCPUs: 2},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				c, _ := start(t, f)

				tc.steps(t, f, c)
				synctest.Wait()
				f.takeCalls()
				release := f.block("cpus", 1)
				c.Set(cpuLimit(t, tc.next))
				synctest.Wait()
				requireSnapshot(t, tc.wantPending, tc.wantPending.State == StateDegraded, c.Snapshot())
				release()
				synctest.Wait()
				require.Equal(t, tc.wantCalls, f.takeCalls())
				requireSnapshot(t, tc.want, tc.want.State == StateDegraded, c.Snapshot())
				if tc.want.State == StateApplied {
					require.Equal(t, checkPass, callsAfter(t, f, recheckInterval), "the recheck runs and removes nothing")
				}
			})
		})
	}
}

// TestControllerStartWithLimitOff checks that a start with the limit off makes no backend calls.
func TestControllerStartWithLimitOff(t *testing.T) {
	cases := []struct {
		name   string
		active Quota
	}{
		{name: "no quota", active: quotaNone},
		{name: "a quota found at start", active: quotaSet(2)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				f.setActive(tc.active)
				c, _ := start(t, f)

				c.Set(limitOff)
				require.True(t, isClosed(c.Initialized()))
				synctest.Wait()
				requireLastUpdate(t, c)
				for range 3 {
					time.Sleep(recheckInterval)
					c.Set(limitOff)
					synctest.Wait()
				}
				requireSnapshot(t, disabled, false, c.Snapshot())
				require.Empty(t, f.takeCalls())
				require.Equal(t, tc.active, f.activeQuota())
			})
		})
	}
}

// TestControllerCallTimeout checks that a backend call that times out fails the pass, and that the pass is retried.
func TestControllerCallTimeout(t *testing.T) {
	cases := []struct {
		kind string
		// percent is the request whose pass makes the blocked call. 0 is limit off, after a pass for a limit of 50%.
		percent   int
		wantRetry []string
	}{
		{kind: "cpus", percent: 50, wantRetry: applyPass(4)},
		{kind: "inspect", percent: 50, wantRetry: applyPass(4)},
		{kind: "apply", percent: 50, wantRetry: applyPass(4)},
		{kind: "remove", percent: 0, wantRetry: []string{"remove"}},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, _ := start(t, f)
				if tc.percent == 0 {
					c.Set(cpuLimit(t, 50))
					synctest.Wait()
				}

				f.block(tc.kind, 1)
				c.Set(cpuLimit(t, tc.percent))
				time.Sleep(backendCallTimeout - time.Millisecond)
				synctest.Wait()
				require.Equal(t, StatePending, c.Snapshot().State)
				require.NoError(t, c.Snapshot().Err)

				time.Sleep(time.Millisecond)
				synctest.Wait()
				f.takeCalls()
				require.Equal(t, StateDegraded, c.Snapshot().State)
				require.ErrorIs(t, c.Snapshot().Err, context.DeadlineExceeded)
				require.Equal(t, tc.wantRetry, callsAfter(t, f, retryMinDelay))
			})
		})
	}
}

// TestControllerStopDuringHangingCall checks that Run stops at once during a call and leaves the quota as it is.
func TestControllerStopDuringHangingCall(t *testing.T) {
	pending := Snapshot{State: StatePending, Configured: cpuLimit(t, 50)}
	cases := []struct {
		name string
		// The nth call of kind hangs.
		kind      string
		n         int
		wantCalls []string
	}{
		{name: "CPU count", kind: "cpus", n: 1, wantCalls: []string{"cpus"}},
		{name: "check", kind: "inspect", n: 1, wantCalls: []string{"cpus", "inspect"}},
		{name: "Apply", kind: "apply", n: 1, wantCalls: []string{"cpus", "inspect", "apply 4"}},
		{name: "check after Apply", kind: "inspect", n: 2, wantCalls: applyPass(4)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				f.block(tc.kind, tc.n)
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, StatePending, c.Snapshot().State)
				begin := time.Now()
				stop()
				require.Zero(t, time.Since(begin))
				requireSnapshot(t, pending, false, c.Snapshot())
				requireLastUpdate(t, c)
				require.Equal(t, tc.wantCalls, f.takeCalls())
				require.False(t, isClosed(c.Initialized()), "a stop does not close Initialized")
			})
		})
	}
}

func TestControllerSameValueSetDoesNotStarve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		f.onInspect = func(ctx context.Context) (Inspection, error) {
			select {
			case <-time.After(200 * time.Millisecond):
			case <-ctx.Done():
				return Inspection{}, ctx.Err()
			}
			return f.model(), nil
		}
		c, _ := start(t, f)

		for range 20 {
			c.Set(cpuLimit(t, 50))
			time.Sleep(100 * time.Millisecond)
		}
		synctest.Wait()
		s := c.Snapshot()
		require.Equal(t, StateApplied, s.State)
		require.Equal(t, quotaSet(4), s.ActiveQuota)
		requireLastUpdate(t, c)
	})
}

// TestControllerNilUnsupportedIsAFailure checks that a nil *UnsupportedError returned as an error is a failure.
func TestControllerNilUnsupportedIsAFailure(t *testing.T) {
	var nilUnsupported error = (*UnsupportedError)(nil)
	cases := []struct {
		kind string
		// percent is the request whose pass makes the failing call. 0 is limit off, after a pass for a limit of 50%.
		percent   int
		wantCalls []string
	}{
		{kind: "cpus", percent: 50, wantCalls: []string{"cpus"}},
		{kind: "inspect", percent: 50, wantCalls: checkPass},
		{kind: "apply", percent: 50, wantCalls: applyPass(4)},
		{kind: "remove", percent: 0, wantCalls: []string{"remove"}},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, _ := start(t, f)
				if tc.percent == 0 {
					c.Set(cpuLimit(t, 50))
					synctest.Wait()
					f.takeCalls()
				}

				f.fail(tc.kind, nilUnsupported)
				c.Set(cpuLimit(t, tc.percent))
				synctest.Wait()
				require.Equal(t, tc.wantCalls, f.takeCalls())
				s := c.Snapshot()
				require.Equal(t, StateDegraded, s.State)
				require.Error(t, s.Err)
				require.Empty(t, s.Reason)
				require.Equal(t, tc.wantCalls, callsAfter(t, f, retryMinDelay), "the failure is retried")
			})
		})
	}
}

func TestControllerSameValueSetKeepsUnsupported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		f.fail("apply", errNoSystemd)
		c, _ := start(t, f)
		unsupported := Snapshot{
			State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, ActiveQuota: quotaNone,
			EffectiveQuota: quotaNone, Reason: "no systemd",
		}

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, applyPass(4), f.takeCalls())
		requireSnapshot(t, unsupported, false, c.Snapshot())

		release := f.block("apply", 1)
		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, []string{"cpus", "inspect", "apply 4"}, f.takeCalls())
		requireSnapshot(t, unsupported, false, c.Snapshot())
		requireLastUpdate(t, c)

		release()
		synctest.Wait()
		require.Equal(t, []string{"inspect"}, f.takeCalls())
		requireSnapshot(t, unsupported, false, c.Snapshot())

		release = f.block("cpus", 1)
		c.Set(cpuLimit(t, 25))
		synctest.Wait()
		require.Equal(t, StateUnsupported, c.Snapshot().State, "a changed value keeps the unsupported result until its pass ends")
		release()
	})
}

// TestControllerCheckDecidesAfterUnsupportedApply checks that a matching quota is applied after an unsupported Apply.
func TestControllerCheckDecidesAfterUnsupportedApply(t *testing.T) {
	t.Run("matching quota after Apply", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			applyThen(quotaSet(4), errNoSystemd, nil)(f)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, applyPass(4), f.takeCalls())
			requireSnapshot(t, applied(t, 50), false, c.Snapshot())

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, checkPass, f.takeCalls(), "the quota matches, so Apply is not called")
			requireSnapshot(t, applied(t, 50), false, c.Snapshot())
		})
	})
	t.Run("matching quota after an unsupported pass", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("apply", errNoSystemd)
			c, _ := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, applyPass(4), f.takeCalls())
			require.Equal(t, StateUnsupported, c.Snapshot().State)

			f.setActive(quotaSet(4))
			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, checkPass, f.takeCalls(), "the quota matches, so Apply is not called")
			requireSnapshot(t, applied(t, 50), false, c.Snapshot())
		})
	})
}

func TestControllerUpdatesWithConcurrentReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		var mu sync.Mutex
		var last Snapshot
		done := make(chan struct{})
		go func() {
			for {
				select {
				case s := <-c.Updates():
					mu.Lock()
					last = s
					mu.Unlock()
				case <-done:
					return
				}
			}
		}()
		defer close(done)

		for i := range 200 {
			c.Set(cpuLimit(t, 1+i%100))
			if i%10 == 0 {
				c.Set(limitOff)
			}
		}
		synctest.Wait()
		mu.Lock()
		got := last
		mu.Unlock()
		require.Equal(t, c.Snapshot(), got)
		require.False(t, f.callsOverlapped())
	})
}

func TestControllerRunDoesNotStartPassAfterCancel(t *testing.T) {
	// When the wake and the cancelled ctx are both ready, select picks one at random, so the test repeats.
	for range 20 {
		f := newFakeBackend(testLogicalCPUs)
		log, _ := loggertest.New(t.Name())
		c := NewController(log, f)
		c.Set(cpuLimit(t, 50))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c.Run(ctx)
		require.Empty(t, f.takeCalls())
	}
}

func TestControllerNoWriteAfterCancel(t *testing.T) {
	f := newFakeBackend(testLogicalCPUs)
	f.setActive(quotaSet(2))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.onInspect = func(context.Context) (Inspection, error) {
		cancel()
		return f.model(), nil
	}
	log, _ := loggertest.New(t.Name())
	c := NewController(log, f)

	c.Set(cpuLimit(t, 50))
	c.Run(ctx)
	require.Equal(t, []string{"cpus", "inspect"}, f.takeCalls())
	require.Equal(t, quotaSet(2), f.activeQuota())
}

func TestControllerCallInspectChecksResult(t *testing.T) {
	other := Quota{Kind: "other", CPUs: 2}
	cases := []struct {
		name      string
		active    Quota
		effective Quota
		// hookErr is the error that Inspect returns together with the quotas.
		hookErr       error
		wantErr       bool
		wantActive    Quota
		wantEffective Quota
	}{
		{name: "valid", active: quotaSet(4), effective: quotaSet(2), wantActive: quotaSet(4), wantEffective: quotaSet(2)},
		{name: "error with quotas", active: quotaSet(4), effective: quotaSet(2), hookErr: errBackend},
		{name: "active unknown", active: Quota{}, effective: quotaSet(2), wantErr: true},
		{name: "active other kind", active: other, effective: quotaSet(2), wantErr: true},
		{name: "active NaN", active: quotaSet(math.NaN()), effective: quotaSet(2), wantErr: true},
		{name: "active Inf", active: quotaSet(math.Inf(1)), effective: quotaSet(2), wantErr: true},
		{name: "active -Inf", active: quotaSet(math.Inf(-1)), effective: quotaSet(2), wantErr: true},
		{name: "active zero", active: quotaSet(0), effective: quotaSet(2), wantErr: true},
		{name: "active negative", active: quotaSet(-1), effective: quotaSet(2), wantErr: true},
		{name: "effective unknown", active: quotaSet(4), effective: Quota{}, wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective other kind", active: quotaSet(4), effective: other, wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective NaN", active: quotaSet(4), effective: quotaSet(math.NaN()), wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective Inf", active: quotaSet(4), effective: quotaSet(math.Inf(1)), wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective -Inf", active: quotaSet(4), effective: quotaSet(math.Inf(-1)), wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective zero", active: quotaSet(4), effective: quotaSet(0), wantActive: quotaSet(4), wantEffective: Quota{}},
		{name: "effective negative", active: quotaSet(4), effective: quotaSet(-1), wantActive: quotaSet(4), wantEffective: Quota{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.onInspect = func(context.Context) (Inspection, error) {
				return Inspection{Active: tc.active, Effective: tc.effective}, tc.hookErr
			}
			log, _ := loggertest.New(t.Name())
			c := NewController(log, f)

			ins, err := c.callInspect(context.Background())
			switch {
			case tc.hookErr != nil:
				require.ErrorIs(t, err, tc.hookErr)
			case tc.wantErr:
				require.Error(t, err)
			default:
				require.NoError(t, err)
			}
			// After an error, both quotas are unknown.
			require.Equal(t, Inspection{Active: tc.wantActive, Effective: tc.wantEffective}, ins)
		})
	}
}

// TestControllerRunWaitsForCall checks that Run returns only after a call that ignores its context returns, and that no
// call starts after it.
func TestControllerRunWaitsForCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		release := make(chan struct{})
		f.onApply = func(_ context.Context, cpus float64) error {
			<-release
			f.setActive(quotaSet(cpus))
			return nil
		}
		log, _ := loggertest.New(t.Name())
		c := NewController(log, f)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.Run(ctx)
		}()

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.False(t, isClosed(done), "Run waits for the call")
		close(release)
		<-done
		require.Equal(t, []string{"cpus", "inspect", "apply 4"}, f.takeCalls())
		require.False(t, f.callsOverlapped())
	})
}

// TestControllerStopDuringRemoval checks that Run stops at once during a removal and leaves the quota as it is.
func TestControllerStopDuringRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		f.block("remove", 1)
		c.Set(limitOff)
		synctest.Wait()
		pending := Snapshot{State: StatePending, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(4)}
		requireSnapshot(t, pending, false, c.Snapshot())
		requireLastUpdate(t, c)

		begin := time.Now()
		stop()
		require.Zero(t, time.Since(begin))
		require.Equal(t, []string{"remove"}, f.takeCalls())
		require.Equal(t, quotaSet(4), f.activeQuota())
		requireSnapshot(t, pending, false, c.Snapshot())
		require.Empty(t, c.Updates())
	})
}

// TestControllerRemoveEndsAfterCancel checks that a Remove that succeeds after Run is cancelled is recorded.
func TestControllerRemoveEndsAfterCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f.onRemove = func(context.Context) error {
			cancel()
			f.setActive(quotaNone)
			return nil
		}
		log, _ := loggertest.New(t.Name())
		c := NewController(log, f)
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.Run(ctx)
		}()

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		c.Set(limitOff)
		synctest.Wait()
		require.Error(t, ctx.Err())
		<-done
		require.Equal(t, slices.Concat(applyPass(4), []string{"remove"}), f.takeCalls())
		requireSnapshot(t, disabled, false, c.Snapshot())
		requireLastUpdate(t, c)
	})
}

// TestControllerStaleRemovalHidesQuota checks that a removal that ends after a new limit was set clears the quotas.
func TestControllerStaleRemovalHidesQuota(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		releaseRemove := f.block("remove", 1)
		f.block("cpus", 1)
		c.Set(limitOff)
		synctest.Wait()
		c.Set(cpuLimit(t, 25))
		releaseRemove()
		synctest.Wait()
		requireSnapshot(t, Snapshot{State: StatePending, Configured: cpuLimit(t, 25), LogicalCPUs: testLogicalCPUs, TargetCPUs: 2}, false, c.Snapshot())
		requireLastUpdate(t, c)
	})
}

func TestControllerSameValueSetPublishes(t *testing.T) {
	log, _ := loggertest.New(t.Name())
	c := NewController(log, newFakeBackend(testLogicalCPUs))
	for range 2 {
		c.Set(cpuLimit(t, 50))
		requireLastUpdate(t, c)
	}
}

func TestControllerPassTakesWake(t *testing.T) {
	f := newFakeBackend(testLogicalCPUs)
	log, _ := loggertest.New(t.Name())
	c := NewController(log, f)

	c.Set(cpuLimit(t, 50))
	require.Len(t, c.wakeCh, 1)
	c.runPass(context.Background())
	require.Empty(t, c.wakeCh)
	require.Equal(t, applyPass(4), f.takeCalls())
}

func TestControllerCallTimeoutIsPerCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		callTime := backendCallTimeout * 2 / 3
		f := newFakeBackend(testLogicalCPUs)
		f.onInspect = func(ctx context.Context) (Inspection, error) {
			select {
			case <-time.After(callTime):
			case <-ctx.Done():
				return Inspection{}, ctx.Err()
			}
			return f.model(), nil
		}
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		time.Sleep(2 * callTime)
		synctest.Wait()
		require.Equal(t, applyPass(4), f.takeCalls())
		requireSnapshot(t, applied(t, 50), false, c.Snapshot())
	})
}

func TestControllerRecheckWithFailedCPUCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		f.fail("cpus", errBackend)
		require.Equal(t, []string{"cpus"}, callsAfter(t, f, recheckInterval))
		requireSnapshot(t, Snapshot{State: StateDegraded, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4}, true, c.Snapshot())
	})
}

// TestControllerRecheckWithinTolerance checks that 128 CPUs is within the tolerance of a new target of 128.5 CPUs.
func TestControllerRecheckWithinTolerance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(256)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, applyPass(128), f.takeCalls())

		f.setLogicalCPUs(257)
		require.Equal(t, checkPass, callsAfter(t, f, recheckInterval))
		requireSnapshot(t, Snapshot{
			State: StateApplied, Configured: cpuLimit(t, 50), LogicalCPUs: 257, TargetCPUs: 128.5, ActiveQuota: quotaSet(128),
			EffectiveQuota: quotaSet(128),
		}, false, c.Snapshot())
	})
}

func TestControllerInitializedStaysClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.True(t, isClosed(c.Initialized()))

		release := f.block("cpus", 1)
		c.Set(cpuLimit(t, 25))
		synctest.Wait()
		require.Equal(t, StatePending, c.Snapshot().State)
		require.True(t, isClosed(c.Initialized()))

		f.fail("cpus", errBackend)
		release()
		synctest.Wait()
		require.Equal(t, StateDegraded, c.Snapshot().State)
		require.True(t, isClosed(c.Initialized()))
	})
}

// TestControllerUnsupportedDropsArmedTimer checks that an unsupported pass stops the rechecks of an applied limit.
func TestControllerUnsupportedDropsArmedTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, StateApplied, c.Snapshot().State)
		f.takeCalls()
		f.fail("cpus", errNoSystemd)
		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, []string{"cpus"}, f.takeCalls())
		require.Equal(t, StateUnsupported, c.Snapshot().State)
		requireLastUpdate(t, c)
		requireIdle(t, c, f)
	})
}

func TestControllerUnsupportedResetsRetryDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		f.fail("apply", errBackend)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		require.Equal(t, applyPass(4), callsAfter(t, f, retryMinDelay))
		f.fail("apply", errNoSystemd)
		require.Equal(t, applyPass(4), callsAfter(t, f, 2*retryMinDelay))
		require.Equal(t, StateUnsupported, c.Snapshot().State)

		f.fail("apply", errBackend)
		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		require.Equal(t, applyPass(4), f.takeCalls())
		require.Equal(t, StateDegraded, c.Snapshot().State)
		require.Equal(t, applyPass(4), callsAfter(t, f, retryMinDelay))
	})
}

// TestControllerSlowLogDoesNotBlock checks that Set and Snapshot do not wait for a slow log.
func TestControllerSlowLogDoesNotBlock(t *testing.T) {
	// No synctest: a goroutine that waits for a mutex is not durably blocked, so synctest.Wait would hang.
	logging := make(chan struct{}, 1)
	release := make(chan struct{})
	hook := func(zapcore.Entry) error {
		select {
		case logging <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	core, _ := observer.New(zapcore.DebugLevel)
	log, err := logp.NewZapLogger(zap.New(zapcore.RegisterHooks(core, hook)))
	require.NoError(t, err)

	f := newFakeBackend(testLogicalCPUs)
	f.setActive(quotaSet(4))
	c := NewController(log, f)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	t.Cleanup(func() {
		close(release)
		cancel()
		<-done
	})

	c.Set(cpuLimit(t, 50))
	select {
	case <-logging:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the pass did not log")
	}
	newLimit := cpuLimit(t, 25)
	returned := make(chan Snapshot)
	go func() {
		c.Set(newLimit)
		returned <- c.Snapshot()
	}()
	select {
	case snap := <-returned:
		require.Equal(t, StatePending, snap.State)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Set and Snapshot wait for the log")
	}
}

// start runs a new Controller. stop cancels Run and waits for it.
func start(t *testing.T, b Backend) (*Controller, func()) {
	log, _ := loggertest.New(t.Name())
	c := NewController(log, b)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	t.Cleanup(stop)
	return c, stop
}

// cpuLimit returns a limit of percent, or no limit for 0.
func cpuLimit(t *testing.T, percent int) limits.CPULimit {
	t.Helper()
	var l limits.CPULimit
	if percent > 0 {
		require.NoError(t, l.Unpack(float64(percent)))
	}
	return l
}

// applied returns the snapshot of a confirmed limit of percent on a host with testLogicalCPUs CPUs.
func applied(t *testing.T, percent int) Snapshot {
	q := quotaSet(float64(testLogicalCPUs*percent) / 100)
	return Snapshot{State: StateApplied, Configured: cpuLimit(t, percent), LogicalCPUs: testLogicalCPUs, TargetCPUs: q.CPUs,
		ActiveQuota: q, EffectiveQuota: q}
}

// applyPass returns the calls of a pass that writes a quota of cpus.
func applyPass(cpus float64) []string {
	return []string{"cpus", "inspect", fmt.Sprintf("apply %.4g", cpus), "inspect"}
}

func failing(kind string, err error) func(f *fakeBackend) {
	return func(f *fakeBackend) { f.fail(kind, err) }
}

// applyThen makes Apply set the quota to q and return applyErr. The Inspect calls after it return checkErr.
func applyThen(q Quota, applyErr, checkErr error) func(f *fakeBackend) {
	return func(f *fakeBackend) {
		f.onApply = func(context.Context, float64) error {
			f.setActive(q)
			f.fail("inspect", checkErr)
			return applyErr
		}
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// callsAfter checks that no backend call runs before d from now, and returns the calls made at d.
func callsAfter(t *testing.T, f *fakeBackend, d time.Duration) []string {
	t.Helper()
	time.Sleep(d - time.Millisecond)
	synctest.Wait()
	require.Empty(t, f.takeCalls(), "no call before %v", d)
	time.Sleep(time.Millisecond)
	synctest.Wait()
	return f.takeCalls()
}

// requireIdle checks that no backend call and no new snapshot happen for a long time.
func requireIdle(t *testing.T, c *Controller, f *fakeBackend) {
	t.Helper()
	time.Sleep(10 * recheckInterval)
	synctest.Wait()
	require.Empty(t, f.takeCalls())
	require.Empty(t, c.Updates())
}

// requireLastUpdate checks that Updates holds the current Snapshot and nothing else.
func requireLastUpdate(t *testing.T, c *Controller) {
	t.Helper()
	require.Equal(t, c.Snapshot(), requireUpdate(t, c))
}

// requireUpdate returns the Snapshot that Updates holds. It fails when Updates is empty.
func requireUpdate(t *testing.T, c *Controller) Snapshot {
	t.Helper()
	select {
	case s := <-c.Updates():
		return s
	default:
		require.FailNow(t, "no snapshot on Updates")
		return Snapshot{}
	}
}

// requireSnapshot compares got with want. It checks only whether Err is set, not its text.
func requireSnapshot(t *testing.T, want Snapshot, wantErr bool, got Snapshot) {
	t.Helper()
	if wantErr {
		require.Error(t, got.Err)
	} else {
		require.NoError(t, got.Err)
	}
	want.Err, got.Err = nil, nil
	require.Equal(t, want, got)
}
