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
	capOff       = limits.CPULimit{}
	// checkPass is the calls of a pass that finds the right quota.
	checkPass = []string{"cpus", "inspect"}
	// disabled is the snapshot with the cap off and no quota to remove.
	disabled = Snapshot{State: StateDisabled}
)

// TestControllerTimes checks the literal values of the time constants that other tests use.
func TestControllerTimes(t *testing.T) {
	t.Run("an applied cap is checked again after one minute", func(t *testing.T) {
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
	t.Run("the removal when Run stops is stopped after 5 seconds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.block("remove", 1)
			begin := time.Now()
			stop()
			require.Equal(t, 5*time.Second, time.Since(begin))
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

// TestControllerPass checks the first pass for a cap of 50%, and when the next pass runs.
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
		{name: "applies the cap", wantCalls: applyPass(4), want: applied(t, 50)},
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
			setup:     otherWriterSets(quotaSet(4), errNoSystemd),
			wantCalls: applyPass(4),
			want:      applied(t, 50),
		},
		{
			name: "Apply unsupported and the check after it finds a wrong quota", setup: otherWriterSets(quotaSet(3), errNoSystemd), wantCalls: applyPass(4),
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
			name: "a cap of 100% is still a quota", logicalCPUs: 8, percent: 100, active: quotaSet(4), wantCalls: applyPass(8),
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
		// before are set one by one, each after its pass ends or blocks. then are set while the call blocks. 0 is cap off.
		before, then []int
		// wantBlocked is the state while the call blocks. The zero value means StatePending.
		wantBlocked State
		wantCalls   []string
		wantQuota   Quota
	}{
		{
			name: "CPU count blocks", kind: "cpus", n: 1, before: []int{50}, then: []int{25},
			wantCalls: slices.Concat([]string{"cpus"}, applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			// The stale check still sees the quota, so the quota is removed.
			name: "first check blocks, then cap off", kind: "inspect", n: 1, before: []int{50}, then: []int{0},
			setup:       func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			wantBlocked: StateDisabled,
			wantCalls:   []string{"cpus", "inspect", "remove"}, wantQuota: quotaNone,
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
			// The stale Apply may have written, so the quota is removed.
			name: "Apply blocks, then cap off", kind: "apply", n: 1, before: []int{50}, then: []int{0},
			wantBlocked: StateDisabled,
			wantCalls:   []string{"cpus", "inspect", "apply 4", "remove"}, wantQuota: quotaNone,
		},
		{
			name: "check after Apply blocks", kind: "inspect", n: 2, before: []int{50}, then: []int{25},
			wantCalls: slices.Concat(applyPass(4), applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			name: "Remove blocks, then a new cap", kind: "remove", n: 1, before: []int{50, 0}, then: []int{25},
			wantCalls: slices.Concat(applyPass(4), []string{"remove"}, applyPass(2)), wantQuota: quotaSet(2),
		},
		{
			// The blocked Remove succeeds, so the last pass has nothing to remove.
			name: "Remove blocks, then cap on and off", kind: "remove", n: 1, before: []int{50, 0}, then: []int{50, 0},
			wantCalls: slices.Concat(applyPass(4), []string{"remove"}), wantQuota: quotaNone,
		},
		{
			// The stale pass sees and writes no quota, so nothing is removed.
			name: "unsupported check blocks, then cap off", kind: "inspect", n: 1, before: []int{50}, then: []int{0},
			setup:       failing("inspect", errNoSystemd),
			wantBlocked: StateDisabled,
			wantCalls:   []string{"cpus", "inspect"}, wantQuota: quotaNone,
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
				c, stop := start(t, f)

				for _, percent := range tc.before {
					c.Set(cpuLimit(t, percent))
					synctest.Wait()
				}
				for _, percent := range tc.then {
					c.Set(cpuLimit(t, percent))
				}
				synctest.Wait()
				wantBlocked := tc.wantBlocked
				if wantBlocked == "" {
					wantBlocked = StatePending
				}
				require.Equal(t, wantBlocked, c.Snapshot().State)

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

				if last > 0 {
					stop()
					require.Equal(t, []string{"remove"}, f.takeCalls())
				} else {
					requireIdle(t, c, f)
					stop()
					require.Empty(t, f.takeCalls())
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
			requireSnapshot(t, Snapshot{State: StatePending, Configured: cpuLimit(t, 25)}, false, c.Snapshot())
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
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			f.fail("remove", errBackend)
			c.Set(capOff)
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
			stop()
			require.Empty(t, f.takeCalls())
		})
	})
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
			// The applied quota stays removable: a cap off or a stop still calls Remove, and an unsupported Remove is a
			// failure, see TestControllerQuotaStaysRemovableAfterUnsupported.
			name: "the host became unsupported", change: func(f *fakeBackend) { f.fail("inspect", errNoSystemd) }, wantCalls: checkPass,
			want: Snapshot{State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, stop := start(t, f)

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

				stop()
				require.Equal(t, []string{"remove"}, f.takeCalls(), "a quota was written, so Run removes it when it stops")
			})
		})
	}
}

// TestControllerChangePending checks the snapshot while a pass changes the quota.
func TestControllerChangePending(t *testing.T) {
	cases := []struct {
		name    string
		trigger func(t *testing.T, f *fakeBackend, c *Controller)
		// next is the cap that the pass applies.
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
			name:    "a new cap",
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

// TestControllerCapOffRemovesQuota checks that turning the cap off after a pass for a cap that saw or wrote a quota
// removes the quota.
func TestControllerCapOffRemovesQuota(t *testing.T) {
	cases := []struct {
		name      string
		setup     func(f *fakeBackend)
		passCalls []string
		afterPass func(f *fakeBackend)
		// measured is the quota that the last pass for the cap read.
		measured Quota
	}{
		{name: "a quota it set", passCalls: applyPass(4), measured: quotaSet(4)},
		{
			name:      "a matching quota found",
			setup:     func(f *fakeBackend) { f.setActive(quotaSet(4)) },
			passCalls: checkPass,
			measured:  quotaSet(4),
		},
		{
			name:      "a quota changed by someone else",
			passCalls: applyPass(4),
			afterPass: func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			measured:  quotaSet(4),
		},
		{
			// A failed Apply may have written a quota.
			name:      "after a failed Apply",
			setup:     failing("apply", errBackend),
			passCalls: applyPass(4),
			measured:  quotaNone,
		},
		{
			name:      "after a failed Apply, a quota set by someone else",
			setup:     failing("apply", errBackend),
			passCalls: applyPass(4),
			afterPass: func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			measured:  quotaNone,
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
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, tc.passCalls, f.takeCalls())
				if tc.afterPass != nil {
					tc.afterPass(f)
				}
				f.takeCalls()
				release := f.block("remove", 1)
				c.Set(capOff)
				synctest.Wait()
				requireSnapshot(t, Snapshot{
					State: StatePending, ActiveQuota: tc.measured, EffectiveQuota: tc.measured,
				}, false, c.Snapshot())
				release()
				synctest.Wait()
				require.Equal(t, []string{"remove"}, f.takeCalls())
				requireSnapshot(t, disabled, false, c.Snapshot())
				requireLastUpdate(t, c)

				requireIdle(t, c, f)
				stop()
				require.Empty(t, f.takeCalls(), "the controller may no longer remove the quota, so stopping leaves it alone")
				require.Equal(t, quotaNone, f.activeQuota())
			})
		})
	}
}

// TestControllerUnsupportedRemoveIsAFailure checks that an unsupported Remove after an applied cap is a failure.
func TestControllerUnsupportedRemoveIsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		for _, kind := range []string{"cpus", "inspect", "apply", "remove"} {
			f.fail(kind, errNoSystemd)
		}
		c.Set(capOff)
		synctest.Wait()
		require.Equal(t, []string{"remove"}, f.takeCalls())
		require.Equal(t, []string{"remove"}, callsAfter(t, f, retryMinDelay))
		requireSnapshot(t, Snapshot{State: StateDegraded}, true, c.Snapshot())
		requireLastUpdate(t, c)
		require.Equal(t, quotaSet(4), f.activeQuota())
		require.True(t, isClosed(c.Initialized()))

		f.fail("remove", nil)
		require.Equal(t, []string{"remove"}, callsAfter(t, f, 2*retryMinDelay))
		requireSnapshot(t, disabled, false, c.Snapshot())
		requireLastUpdate(t, c)
		require.Equal(t, quotaNone, f.activeQuota())

		requireIdle(t, c, f)
		stop()
		require.Empty(t, f.takeCalls())
	})
}

// TestControllerQuotaStaysRemovableAfterUnsupported checks that an applied quota is still removed after a recheck finds
// the host unsupported.
func TestControllerQuotaStaysRemovableAfterUnsupported(t *testing.T) {
	setup := func(t *testing.T) (*fakeBackend, *Controller, func()) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)
		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		for _, kind := range []string{"cpus", "inspect", "apply", "remove"} {
			f.fail(kind, errNoSystemd)
		}
		require.Equal(t, []string{"cpus"}, callsAfter(t, f, recheckInterval))
		requireSnapshot(t, Snapshot{
			State: StateUnsupported, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4, Reason: "no systemd",
		}, false, c.Snapshot())
		requireLastUpdate(t, c)
		return f, c, stop
	}
	t.Run("cap off", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, c, stop := setup(t)

			c.Set(capOff)
			synctest.Wait()
			require.Equal(t, []string{"remove"}, f.takeCalls())
			requireSnapshot(t, Snapshot{State: StateDegraded}, true, c.Snapshot())
			requireLastUpdate(t, c)
			require.Equal(t, []string{"remove"}, callsAfter(t, f, retryMinDelay))
			require.Equal(t, []string{"remove"}, callsAfter(t, f, 2*retryMinDelay))
			require.Equal(t, quotaSet(4), f.activeQuota())

			f.fail("remove", nil)
			require.Equal(t, []string{"remove"}, callsAfter(t, f, 4*retryMinDelay))
			requireSnapshot(t, disabled, false, c.Snapshot())
			requireLastUpdate(t, c)
			require.Equal(t, quotaNone, f.activeQuota())

			requireIdle(t, c, f)
			stop()
			require.Empty(t, f.takeCalls())
		})
	})
	t.Run("Run stops", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, _, stop := setup(t)

			stop()
			require.Equal(t, []string{"remove"}, f.takeCalls())
			require.Equal(t, quotaSet(4), f.activeQuota())
		})
	})
}

// TestControllerCapOffAfterUnsupportedPass checks that turning the cap off after an unsupported pass removes a quota
// only when the pass saw or wrote one.
func TestControllerCapOffAfterUnsupportedPass(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// wantRemove is true when the pass saw or may have written a quota.
		wantRemove bool
	}{
		{name: "CPU count unsupported", setup: failing("cpus", errNoSystemd)},
		{name: "check unsupported", setup: failing("inspect", errNoSystemd)},
		{name: "Apply unsupported", setup: failing("apply", errNoSystemd)},
		{name: "Apply and the check after it unsupported", setup: applyThen(quotaNone, errNoSystemd, errNoSystemd)},
		{name: "check after Apply unsupported", setup: applyThen(quotaNone, nil, errNoSystemd), wantRemove: true},
		{
			name: "Apply unsupported after the check saw a quota",
			setup: func(f *fakeBackend) {
				f.setActive(quotaSet(2))
				f.fail("apply", errNoSystemd)
			},
			wantRemove: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				tc.setup(f)
				f.fail("remove", errNoSystemd)
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, StateUnsupported, c.Snapshot().State)
				f.takeCalls()
				c.Set(capOff)
				if tc.wantRemove {
					synctest.Wait()
					require.Equal(t, []string{"remove"}, f.takeCalls())
					requireSnapshot(t, Snapshot{State: StateDegraded}, true, c.Snapshot())
					requireLastUpdate(t, c)
					require.Equal(t, []string{"remove"}, callsAfter(t, f, retryMinDelay))
					stop()
					require.Equal(t, []string{"remove"}, f.takeCalls())
					return
				}
				requireSnapshot(t, disabled, false, c.Snapshot())
				synctest.Wait()
				require.Empty(t, f.takeCalls())
				requireSnapshot(t, disabled, false, c.Snapshot())
				requireLastUpdate(t, c)

				requireIdle(t, c, f)
				stop()
				require.Empty(t, f.takeCalls())
			})
		})
	}
}

// TestControllerKeepsQuotaOfAnotherWriter checks that an unsupported Apply does not make a quota removable. A later pass
// that sees the quota does.
func TestControllerKeepsQuotaOfAnotherWriter(t *testing.T) {
	for name, q := range map[string]Quota{"a wrong quota": quotaSet(3), "a matching quota": quotaSet(4)} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				otherWriterSets(q, errNoSystemd)(f)
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.takeCalls()
				c.Set(capOff)
				synctest.Wait()
				require.Empty(t, f.takeCalls())
				requireSnapshot(t, disabled, false, c.Snapshot())
				stop()
				require.Empty(t, f.takeCalls())
				require.Equal(t, q, f.activeQuota())
			})
		})
	}
}

// TestControllerCapOffDuringFirstPass checks the snapshots when the cap goes off during the first pass for a cap.
func TestControllerCapOffDuringFirstPass(t *testing.T) {
	pending := Snapshot{State: StatePending}
	t.Run("before a quota is seen, nothing is removed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.setActive(quotaSet(2))
			release := f.block("cpus", 1)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(capOff)
			requireSnapshot(t, disabled, false, requireUpdate(t, c))

			release()
			synctest.Wait()
			require.Equal(t, []string{"cpus"}, f.takeCalls())
			requireSnapshot(t, disabled, false, c.Snapshot())
			requireIdle(t, c, f)
			stop()
			require.Empty(t, f.takeCalls())
			require.Equal(t, quotaSet(2), f.activeQuota())
		})
	})
	t.Run("during Apply, the quota is removed after Apply returns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			releaseApply := f.block("apply", 1)
			releaseRemove := f.block("remove", 1)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(capOff)
			requireSnapshot(t, disabled, false, requireUpdate(t, c))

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
			stop()
			require.Empty(t, f.takeCalls())
		})
	})
	t.Run("Run stops during Apply, and Updates matches Snapshot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.block("apply", 1)
			f.fail("remove", errBackend)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, StatePending, requireUpdate(t, c).State)
			c.Set(capOff)
			requireSnapshot(t, disabled, false, requireUpdate(t, c))

			stop()
			require.Equal(t, StatePending, c.Snapshot().State)
			requireLastUpdate(t, c)
		})
	})
}

func TestControllerCapOnAfterOff(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// steps run before the cap of next is set.
		steps       func(t *testing.T, f *fakeBackend, c *Controller)
		next        int
		wantPending Snapshot
		wantCalls   []string
		want        Snapshot
	}{
		{
			name:  "nothing was removed",
			setup: func(f *fakeBackend) { f.setActive(quotaSet(2)) },
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(capOff) },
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
				c.Set(capOff)
				synctest.Wait()
				require.Equal(t, StateDegraded, c.Snapshot().State)
			},
			next:        50,
			wantPending: Snapshot{State: StatePending, Configured: cpuLimit(t, 50), LogicalCPUs: testLogicalCPUs, TargetCPUs: 4},
			wantCalls:   checkPass,
			want:        applied(t, 50),
		},
		{
			name: "after a removal, the old quota is not shown",
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				c.Set(capOff)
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
				requireSnapshot(t, tc.wantPending, false, c.Snapshot())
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

func TestControllerCapOffDoesNotTouchQuota(t *testing.T) {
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
				c, stop := start(t, f)

				c.Set(capOff)
				require.True(t, isClosed(c.Initialized()))
				synctest.Wait()
				requireLastUpdate(t, c)
				for range 3 {
					time.Sleep(recheckInterval)
					c.Set(capOff)
					synctest.Wait()
				}
				requireSnapshot(t, disabled, false, c.Snapshot())

				stop()
				require.Empty(t, f.takeCalls())
				require.Equal(t, tc.active, f.activeQuota())
			})
		})
	}
}

func TestControllerStopRemoval(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fakeBackend)
		// steps run before Run stops.
		steps      func(t *testing.T, f *fakeBackend, c *Controller)
		wantRemove bool
	}{
		{
			name:  "cap off and no quota to remove",
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(capOff) },
		},
		{
			name:       "leftover found with the cap on",
			setup:      func(f *fakeBackend) { f.setActive(quotaSet(4)) },
			steps:      func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 50)) },
			wantRemove: true,
		},
		{
			name:  "leftover found, then the check fails",
			setup: func(f *fakeBackend) { f.setActive(quotaSet(4)) },
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.fail("inspect", errBackend)
				c.Set(cpuLimit(t, 50))
			},
			wantRemove: true,
		},
		{
			name:  "leftover found with the cap on, then removed with the cap off",
			setup: func(f *fakeBackend) { f.setActive(quotaSet(4)) },
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				c.Set(capOff)
			},
		},
		{
			name:  "CPU count unsupported",
			setup: failing("cpus", errNoSystemd),
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 50)) },
		},
		{
			name: "check and Remove unsupported",
			setup: func(f *fakeBackend) {
				f.fail("inspect", errNoSystemd)
				f.fail("remove", errNoSystemd)
			},
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 50)) },
		},
		{
			name:  "Apply unsupported",
			setup: failing("apply", errNoSystemd),
			steps: func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 50)) },
		},
		{
			name: "Apply fails on a leftover that does not match",
			setup: func(f *fakeBackend) {
				f.setActive(quotaSet(2))
				f.fail("apply", errBackend)
			},
			steps:      func(t *testing.T, f *fakeBackend, c *Controller) { c.Set(cpuLimit(t, 50)) },
			wantRemove: true,
		},
		{
			name:  "the quota is changed by someone else after a failed pass",
			setup: failing("apply", errBackend),
			steps: func(t *testing.T, f *fakeBackend, c *Controller) {
				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, StateDegraded, c.Snapshot().State)
				f.setActive(quotaSet(4))
			},
			wantRemove: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				if tc.setup != nil {
					tc.setup(f)
				}
				c, stop := start(t, f)

				tc.steps(t, f, c)
				synctest.Wait()
				f.takeCalls()
				stop()
				if tc.wantRemove {
					require.Equal(t, []string{"remove"}, f.takeCalls())
				} else {
					require.Empty(t, f.takeCalls())
				}
				require.Equal(t, quotaNone, f.activeQuota())
			})
		})
	}
}

func TestControllerStopRemovalFailure(t *testing.T) {
	cases := []struct {
		name   string
		capOff bool
	}{
		{name: "Remove fails"},
		{name: "Remove fails with the cap off", capOff: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				f.fail("remove", errBackend)
				if tc.capOff {
					c.Set(capOff)
					synctest.Wait()
				}
				f.takeCalls()
				stop()
				require.Equal(t, []string{"remove"}, f.takeCalls())
			})
		})
	}
}

// TestControllerCallTimeout checks that a backend call that times out fails the pass, and that the pass is retried.
func TestControllerCallTimeout(t *testing.T) {
	cases := []struct {
		kind string
		// percent is the request whose pass makes the blocked call. 0 is cap off, after a pass for a cap of 50%.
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

func TestControllerStopDuringHangingCall(t *testing.T) {
	pending := Snapshot{State: StatePending, Configured: cpuLimit(t, 50)}
	cases := []struct {
		name string
		// The nth call of kind hangs.
		kind string
		n    int
		// wantCalls include the removal when Run stops, if any.
		wantCalls []string
		// want is the snapshot when Run stops. wantTime is how long Run takes to stop.
		want     Snapshot
		wantTime time.Duration
	}{
		{name: "CPU count", kind: "cpus", n: 1, wantCalls: []string{"cpus"}, want: pending},
		{name: "check", kind: "inspect", n: 1, wantCalls: []string{"cpus", "inspect"}, want: pending},
		{name: "Apply", kind: "apply", n: 1, wantCalls: []string{"cpus", "inspect", "apply 4", "remove"}, want: pending},
		{name: "check after Apply", kind: "inspect", n: 2, wantCalls: slices.Concat(applyPass(4), []string{"remove"}), want: pending},
		{
			name: "removal when Run stops", kind: "remove", n: 1, wantCalls: slices.Concat(applyPass(4), []string{"remove"}),
			want: applied(t, 50), wantTime: stopRemoveTimeout,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				f.block(tc.kind, tc.n)
				c, stop := start(t, f)

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				require.Equal(t, tc.want.State, c.Snapshot().State)
				begin := time.Now()
				stop()
				require.Equal(t, tc.wantTime, time.Since(begin))
				requireSnapshot(t, tc.want, false, c.Snapshot())
				requireLastUpdate(t, c)
				require.Equal(t, tc.wantCalls, f.takeCalls())
				require.Equal(t, tc.want.State == StateApplied, isClosed(c.Initialized()), "a stop does not close Initialized")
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
		// percent is the request whose pass makes the failing call. 0 is cap off, after a pass for a cap of 50%.
		percent   int
		wantCalls []string
		// wantStopRemove is true when a quota may exist when Run stops.
		wantStopRemove bool
	}{
		{kind: "cpus", percent: 50, wantCalls: []string{"cpus"}},
		{kind: "inspect", percent: 50, wantCalls: checkPass},
		{kind: "apply", percent: 50, wantCalls: applyPass(4), wantStopRemove: true},
		{kind: "remove", percent: 0, wantCalls: []string{"remove"}, wantStopRemove: true},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				c, stop := start(t, f)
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

				f.fail(tc.kind, nil)
				stop()
				if tc.wantStopRemove {
					require.Equal(t, []string{"remove"}, f.takeCalls())
				} else {
					require.Empty(t, f.takeCalls())
				}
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
		require.Equal(t, StatePending, c.Snapshot().State, "a changed value forgets the unsupported result")
		release()
	})
}

// TestControllerCheckDecidesAfterUnsupportedApply checks that a matching quota is applied after an unsupported Apply.
func TestControllerCheckDecidesAfterUnsupportedApply(t *testing.T) {
	t.Run("matching quota after Apply", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			otherWriterSets(quotaSet(4), errNoSystemd)(f)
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
				c.Set(capOff)
			}
		}
		synctest.Wait()
		mu.Lock()
		got := last
		mu.Unlock()
		require.Equal(t, c.Snapshot(), got)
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
	require.Equal(t, []string{"cpus", "inspect", "remove"}, f.takeCalls(), "only the removal when Run stops runs after the cancel")
	require.Equal(t, quotaNone, f.activeQuota())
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

// TestControllerCallsDoNotOverlap checks that the removal at stop waits for a call that ignores its context.
func TestControllerCallsDoNotOverlap(t *testing.T) {
	cases := []struct {
		kind        string
		wantRunning []string
	}{
		{kind: "apply", wantRunning: []string{"cpus", "inspect", "apply 4"}},
		{kind: "remove", wantRunning: []string{"remove"}},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeBackend(testLogicalCPUs)
				release := make(chan struct{})
				closeRelease := sync.OnceFunc(func() { close(release) })
				defer closeRelease()
				f.onApply = func(_ context.Context, cpus float64) error {
					if tc.kind == "apply" {
						<-release
					}
					f.setActive(quotaSet(cpus))
					return nil
				}
				removes := 0
				f.onRemove = func(context.Context) error {
					removes++
					if tc.kind == "remove" && removes == 1 {
						<-release
						return errBackend
					}
					f.setActive(quotaNone)
					return nil
				}
				log, _ := loggertest.New(t.Name())
				c := NewController(log, f)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan struct{})
				go func() {
					defer close(done)
					c.Run(ctx)
				}()

				c.Set(cpuLimit(t, 50))
				synctest.Wait()
				if tc.kind == "remove" {
					f.takeCalls()
					c.Set(capOff)
					synctest.Wait()
				}
				cancel()
				synctest.Wait()
				require.Equal(t, tc.wantRunning, f.takeCalls())
				closeRelease()
				<-done
				require.Equal(t, []string{"remove"}, f.takeCalls())
				require.False(t, f.callsOverlapped())
			})
		})
	}
}

func TestControllerStopDuringCapOffRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		f.takeCalls()
		f.block("remove", 1)
		c.Set(capOff)
		synctest.Wait()
		require.Equal(t, StatePending, c.Snapshot().State)

		begin := time.Now()
		stop()
		require.Zero(t, time.Since(begin))
		require.Equal(t, []string{"remove", "remove"}, f.takeCalls())
		require.Equal(t, quotaNone, f.activeQuota())
		requireSnapshot(t, disabled, false, c.Snapshot())
		requireLastUpdate(t, c)
	})
}

// TestControllerStopCleanupState checks the snapshot after the removal when Run stops, and after a Set that follows.
func TestControllerStopCleanupState(t *testing.T) {
	t.Run("an unsupported pass that sees no quota leaves nothing to remove", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("inspect", errNoSystemd)
			f.fail("remove", errNoSystemd)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			stop()
			require.Empty(t, f.takeCalls())
			c.Set(capOff)
			requireSnapshot(t, disabled, false, c.Snapshot())
		})
	})
	t.Run("an unsupported Remove keeps the quota to remove", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.takeCalls()
			for _, kind := range []string{"cpus", "inspect", "apply", "remove"} {
				f.fail(kind, errNoSystemd)
			}
			stop()
			require.Equal(t, []string{"remove"}, f.takeCalls())
			require.Equal(t, quotaSet(4), f.activeQuota())
			requireSnapshot(t, applied(t, 50), false, c.Snapshot())

			// The quota may still be set, so the cap off is not disabled.
			c.Set(capOff)
			requireSnapshot(t, Snapshot{State: StatePending, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(4)}, false, c.Snapshot())
			requireLastUpdate(t, c)
		})
	})
	t.Run("a failed Remove with the cap off stays degraded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.fail("remove", errBackend)
			c.Set(capOff)
			synctest.Wait()
			require.Equal(t, StateDegraded, c.Snapshot().State)
			stop()
			requireSnapshot(t, Snapshot{State: StateDegraded}, true, c.Snapshot())
		})
	})
	t.Run("a new cap after a removal at stop shows unknown quotas", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.block("remove", 1)
			c.Set(capOff)
			synctest.Wait()
			stop()
			c.Set(cpuLimit(t, 25))
			requireSnapshot(t, Snapshot{State: StatePending, Configured: cpuLimit(t, 25), LogicalCPUs: testLogicalCPUs, TargetCPUs: 2}, false, c.Snapshot())
		})
	})
	t.Run("an unsupported Remove during a cap-off removal stays pending", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop := start(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.block("remove", 1)
			c.Set(capOff)
			synctest.Wait()
			pending := Snapshot{State: StatePending, ActiveQuota: quotaSet(4), EffectiveQuota: quotaSet(4)}
			requireSnapshot(t, pending, false, c.Snapshot())
			requireLastUpdate(t, c)
			f.fail("remove", errNoSystemd)
			stop()
			require.Equal(t, quotaSet(4), f.activeQuota())
			requireSnapshot(t, pending, false, c.Snapshot())
			require.Empty(t, c.Updates())
		})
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
		c.Set(capOff)
		synctest.Wait()
		require.Error(t, ctx.Err())
		<-done
		require.Equal(t, slices.Concat(applyPass(4), []string{"remove"}), f.takeCalls())
		requireSnapshot(t, disabled, false, c.Snapshot())
		requireLastUpdate(t, c)
	})
}

func TestControllerSetAfterStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, stop := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		stop()
		require.Equal(t, quotaNone, f.activeQuota())
		requireSnapshot(t, applied(t, 50), false, c.Snapshot())

		c.Set(capOff)
		requireSnapshot(t, disabled, false, c.Snapshot())
		requireLastUpdate(t, c)
	})
}

// TestControllerStaleRemovalHidesQuota checks that a removal that ends after a new cap was set clears the quotas.
func TestControllerStaleRemovalHidesQuota(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeBackend(testLogicalCPUs)
		c, _ := start(t, f)

		c.Set(cpuLimit(t, 50))
		synctest.Wait()
		releaseRemove := f.block("remove", 1)
		f.block("cpus", 1)
		c.Set(capOff)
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

// TestControllerUnsupportedDropsArmedTimer checks that an unsupported pass stops the rechecks of an applied cap.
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
	newCap := cpuLimit(t, 25)
	returned := make(chan Snapshot)
	go func() {
		c.Set(newCap)
		returned <- c.Snapshot()
	}()
	select {
	case snap := <-returned:
		require.Equal(t, StatePending, snap.State)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Set and Snapshot wait for the log")
	}
}

// TestControllerLogs checks the log levels of the controller, while TestLogChange checks the messages.
func TestControllerLogs(t *testing.T) {
	levels := func(logs *observer.ObservedLogs) []zapcore.Level {
		var got []zapcore.Level
		for _, e := range logs.All() {
			got = append(got, e.Level)
		}
		return got
	}
	t.Run("a repeated failure warns once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("apply", errBackend)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			time.Sleep(retryMinDelay)
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel, zapcore.DebugLevel}, levels(logs))
		})
	})
	t.Run("the failure of a stale pass is not logged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("cpus", errBackend)
			release := f.block("cpus", 1)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			c.Set(cpuLimit(t, 25))
			release()
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel}, levels(logs), "only the pass for the latest request logs")
		})
	})
	t.Run("a write logs one line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.InfoLevel}, levels(logs))
		})
	})
	t.Run("a write whose pass became stale is logged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			release := f.block("apply", 1)
			f.block("cpus", 2)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			c.Set(cpuLimit(t, 25))
			release()
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.InfoLevel}, levels(logs))
		})
	})
	t.Run("an Apply error with the right quota", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			applyThen(quotaSet(4), errBackend, nil)(f)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel}, levels(logs))
		})
	})
	t.Run("a failure that moves to another step warns again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("cpus", errBackend)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			f.fail("cpus", nil)
			f.fail("inspect", errBackend)
			time.Sleep(retryMinDelay)
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel, zapcore.WarnLevel}, levels(logs))
		})
	})
	t.Run("a failed Apply, then a wrong quota after Apply warns again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			applies := 0
			f.onApply = func(context.Context, float64) error {
				applies++
				if applies == 1 {
					return errBackend
				}
				f.setActive(quotaSet(3))
				return nil
			}
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			time.Sleep(retryMinDelay)
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel, zapcore.InfoLevel, zapcore.WarnLevel}, levels(logs))
		})
	})
	t.Run("a removal with the cap off logs one line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.setActive(quotaSet(4))
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			logs.TakeAll()
			c.Set(capOff)
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.InfoLevel}, levels(logs))
		})
	})
	t.Run("a removal at stop logs one line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.setActive(quotaSet(4))
			c, stop, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			logs.TakeAll()
			stop()
			require.Equal(t, []zapcore.Level{zapcore.InfoLevel}, levels(logs))
		})
	})
	t.Run("a failed removal at stop warns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.setActive(quotaSet(4))
			f.fail("remove", errBackend)
			c, stop, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			logs.TakeAll()
			stop()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel}, levels(logs))
		})
	})
	t.Run("an unsupported removal warns once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, _, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			logs.TakeAll()
			f.fail("remove", errNoSystemd)
			c.Set(capOff)
			time.Sleep(retryMinDelay)
			synctest.Wait()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel, zapcore.DebugLevel}, levels(logs))
		})
	})
	t.Run("an unsupported removal at stop warns", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			c, stop, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			logs.TakeAll()
			f.fail("remove", errNoSystemd)
			stop()
			require.Equal(t, []zapcore.Level{zapcore.WarnLevel}, levels(logs))
		})
	})
	t.Run("a host that is never supported logs one line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeBackend(testLogicalCPUs)
			f.fail("inspect", errNoSystemd)
			f.fail("remove", errNoSystemd)
			c, stop, logs := startWithLogs(t, f)

			c.Set(cpuLimit(t, 50))
			synctest.Wait()
			stop()
			require.Equal(t, []zapcore.Level{zapcore.InfoLevel}, levels(logs))
		})
	})
}

func start(t *testing.T, b Backend) (*Controller, func()) {
	c, stop, _ := startWithLogs(t, b)
	return c, stop
}

// startWithLogs runs a new Controller. stop cancels Run and waits for it.
func startWithLogs(t *testing.T, b Backend) (*Controller, func(), *observer.ObservedLogs) {
	log, logs := loggertest.New(t.Name())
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
	return c, stop, logs
}

// cpuLimit returns a cap of percent, or no cap for 0.
func cpuLimit(t *testing.T, percent int) limits.CPULimit {
	t.Helper()
	var l limits.CPULimit
	if percent > 0 {
		require.NoError(t, l.Unpack(float64(percent)))
	}
	return l
}

// applied returns the snapshot of a confirmed cap of percent on a host with testLogicalCPUs CPUs.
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

// otherWriterSets makes Apply write nothing and return applyErr, while another writer sets q after each check.
func otherWriterSets(q Quota, applyErr error) func(f *fakeBackend) {
	return func(f *fakeBackend) {
		f.fail("apply", applyErr)
		f.onInspect = func(context.Context) (Inspection, error) {
			ins := f.model()
			f.setActive(q)
			return ins, nil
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
