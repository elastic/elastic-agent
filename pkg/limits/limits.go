// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package limits

import (
	"fmt"
	"math"
	"runtime"
	"sync"

	"github.com/elastic/elastic-agent/internal/pkg/config"
)

var (
	current = limits{
		cfg: LimitsConfig{
			GoMaxProcs: 0, // means GOMAXPROCS is set to the CPU count.
		},
	}
)

type rootConfig struct {
	Agent agentConfig `json:"agent" yaml:"agent" config:"agent"`
}

type agentConfig struct {
	Limits LimitsConfig `json:"limits" yaml:"limits" config:"limits"`
}

type LimitsConfig struct {
	// GoMaxProcs limits the number of operating system threads that can execute user-level Go code simultaneously.
	// Translates into the GOMAXPROCS runtime parameter for each Go process started by the agent and the agent itself.
	// By default is set to `0`, which keeps the Go runtime default: the CPU count, or the cgroup CPU quota if
	// there is one.
	GoMaxProcs int `yaml:"go_max_procs" config:"go_max_procs" json:"go_max_procs"`

	// Collection holds the limits of the collection components that the Agent runs as its own child processes, for
	// example Beats and the OpenTelemetry collector. The Agent itself, the Upgrade Watcher and Endpoint are not
	// covered by these limits. It is excluded from JSON because components must not receive it.
	Collection CollectionLimits `config:"collection" json:"-"`
}

// CollectionLimits holds the limits of the collection components.
type CollectionLimits struct {
	// CPU is the requested CPU limit for the collection components together.
	// The value is a percent of the online logical CPUs, not a number of CPUs.
	// It must be a whole number from 1 to 100. A whole number written as 50.0 or 1e2 is valid.
	// Invalid values are 0, a number out of range, a number with a non-zero decimal part, NaN, infinity, text (also
	// "50"), a unit such as % or m, any boolean, a list, and an object.
	// When cpu is absent, empty or null, the limit is off.
	CPU CPULimit `config:"cpu"`
}

// CPULimit is a limit on CPU use, as a percent of the online logical CPUs.
// The zero value means the limit is off. A config value of 0 is invalid, so that it is not mistaken for "off" or
// "unlimited".
type CPULimit struct {
	percent int
}

// Unpack implements ucfg.Unpacker. It accepts the values described on CollectionLimits.CPU and rejects the
// invalid values listed there. A number can arrive as an integer (a YAML file) or as a float (a JSON policy), so a
// float with a whole value is valid.
// It takes the raw value so that a decimal part is not cut and every invalid value gets the same error.
func (l *CPULimit) Unpack(v any) error {
	var f float64
	switch n := v.(type) {
	case int64:
		f = float64(n)
	case uint64:
		f = float64(n)
	case float64:
		f = n
	default:
		return invalidCPULimit(v)
	}
	// The range check is false for NaN, so it also rejects NaN.
	if !(f >= 1 && f <= 100) || f != math.Trunc(f) {
		return invalidCPULimit(v)
	}
	l.percent = int(f)
	return nil
}

func invalidCPULimit(v any) error {
	if s, ok := v.(string); ok {
		return fmt.Errorf("invalid CPU limit %q: must be a whole number from 1 to 100", s)
	}
	return fmt.Errorf("invalid CPU limit %v: must be a whole number from 1 to 100", v)
}

// Enabled reports whether the limit is on.
func (l CPULimit) Enabled() bool {
	return l.percent > 0
}

// Percent returns the limit in percent, from 1 to 100, or 0 when the limit is off.
func (l CPULimit) Percent() int {
	return l.percent
}

type LimitsOnChangeCallback func(new, old LimitsConfig)

// this struct exists only for grouping variables, it's a singleton
type limits struct {
	mu        sync.RWMutex
	cfg       LimitsConfig
	callbacks map[string]LimitsOnChangeCallback
}

// setRuntimeDefaultGOMAXPROCS restores the Go runtime default for GOMAXPROCS.
// It is a variable so tests can observe that the reset path uses the runtime
// default instead of the number of CPUs.
var setRuntimeDefaultGOMAXPROCS = runtime.SetDefaultGOMAXPROCS

// setGoMaxProcs sets the value of the GoMaxProcs limit.
// if the value is 0, it's reset to the Go runtime default, which follows the
// cgroup CPU quota when there is one.
func (f *limits) set(newLimits *LimitsConfig) {
	if newLimits == nil {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	oldLimits := f.cfg

	// calling `runtime.GOMAXPROCS` is expensive, so we call it only when the value really changed
	if newLimits.GoMaxProcs != oldLimits.GoMaxProcs {
		if newLimits.GoMaxProcs == 0 {
			// runtime.GOMAXPROCS(runtime.NumCPU()) would pin GOMAXPROCS to the
			// CPUs the process may run on and stop the runtime from following
			// the cgroup CPU quota for the rest of the process lifetime.
			setRuntimeDefaultGOMAXPROCS()
		} else {
			_ = runtime.GOMAXPROCS(newLimits.GoMaxProcs)
		}
	}

	if *newLimits == oldLimits {
		return
	}
	f.cfg = *newLimits
	for _, cb := range f.callbacks {
		cb(f.cfg, oldLimits)
	}
}

// AddLimitsOnChangeCallback takes a callback function that will be called with the new and old values
// of limits when any limit changes.
// It also takes a string ID which is used in `RemoveLimitsOnChangeCallback` to de-register the callback.
func AddLimitsOnChangeCallback(cb LimitsOnChangeCallback, id string) {
	current.mu.Lock()
	defer current.mu.Unlock()

	// Initialize callbacks map if necessary.
	if current.callbacks == nil {
		current.callbacks = map[string]LimitsOnChangeCallback{}
	}

	current.callbacks[id] = cb
}

// RemoveLimitsOnChangeCallback removes the callback function associated with the given ID
// (originally passed to `AddLimitsOnChangeCallback`).
func RemoveLimitsOnChangeCallback(id string) {
	current.mu.Lock()
	defer current.mu.Unlock()

	delete(current.callbacks, id)
}

// Parse receives a policy, parses and returns the limits section.
// policy can be a *config.Config, config.Config or anything config.NewConfigFrom
// can work with. If policy is nil, Parse is a no-op.
func Parse(policy any) (*LimitsConfig, error) {
	if policy == nil {
		return nil, nil
	}

	var c *config.Config
	switch policy.(type) {
	case *config.Config:
		c = (policy).(*config.Config)
	case config.Config:
		aa := (policy).(config.Config)
		c = &aa
	default:
		var err error
		c, err = config.NewConfigFrom(policy)
		if err != nil {
			return nil, fmt.Errorf("could not get a config from type %T: %w",
				policy, err)
		}
	}

	if c == nil {
		return nil, nil
	}

	parsedConfig := rootConfig{}
	if err := c.UnpackTo(&parsedConfig); err != nil {
		return nil, fmt.Errorf("could not unpack limits config: %w", err)
	}

	return &parsedConfig.Agent.Limits, nil
}

// Apply receives a config and applies it. If c is nil, Apply is a no-op.
func Apply(c *config.Config) error {
	if c == nil {
		return nil
	}

	var err error

	parsedLimits, err := Parse(c)
	if err != nil {
		return fmt.Errorf("could not apply limits config: %w", err)
	}

	current.set(parsedLimits)

	return nil
}

// GoMaxProcs reports the currently stored limit on the number of operating system threads per process in Go.
// It's possible that the returned value does not reflect the real `runtime.GOMAXPROCS` in case it's been set elsewhere.
func GoMaxProcs() int {
	return current.cfg.GoMaxProcs
}
