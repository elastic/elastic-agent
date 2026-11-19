// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package limits

import (
	"fmt"
	"math"
	"runtime"
	"strconv"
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

	// CPU is the requested CPU limit for the agent and its components together.
	// The value is a percent of the online logical CPUs, not a number of CPUs.
	// It must be a whole percent from 1 to 100, as a number or as numeric text ("50"). 50.0 is valid.
	// Invalid values are 0, any value with a non-zero decimal part, a unit such as % or m, other text, and true.
	// No value means the cap is off.
	// It is excluded from JSON because components must not receive it.
	CPU CPULimit `config:"cpu" json:"-"`
}

// CPULimit is a cap on CPU use, as a percent of the online logical CPUs.
// The zero value means no value, so the cap is off. A config value of 0 is invalid, so that it is not mistaken for
// "off" or "unlimited".
type CPULimit struct {
	percent int
}

// Unpack implements ucfg.Unpacker. It accepts a whole percent from 1 to 100, as a number or as numeric text.
// It rejects 0, any value with a non-zero decimal part, a unit such as % or m, other text, true, lists, and objects.
// The value is a percent of the online logical CPUs, not a number of CPUs.
// It takes the raw value so that a decimal part is not cut and every invalid value gets the same error.
func (l *CPULimit) Unpack(v any) error {
	var f float64
	isNumber := true
	switch n := v.(type) {
	case int64:
		f = float64(n)
	case uint64:
		f = float64(n)
	case float64:
		f = n
	case string:
		var err error
		f, err = strconv.ParseFloat(n, 64)
		isNumber = err == nil
	default:
		isNumber = false
	}
	// The range check is false for NaN, so it also rejects NaN.
	if !isNumber || !(f >= 1 && f <= 100) || f != math.Trunc(f) {
		if s, ok := v.(string); ok {
			return fmt.Errorf("invalid CPU limit %q: must be a whole percent from 1 to 100", s)
		}
		return fmt.Errorf("invalid CPU limit %v: must be a whole percent from 1 to 100", v)
	}
	l.percent = int(f)
	return nil
}

// Enabled reports whether the cap has a value.
func (l CPULimit) Enabled() bool {
	return l.percent > 0
}

// Percent returns the cap as a percentage from 1 to 100, or 0 when there is no value.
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
	changed := false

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
		changed = true
	}

	if changed {
		f.cfg = *newLimits
		for _, cb := range f.callbacks {
			cb(f.cfg, oldLimits)
		}
	}
}

// AddLimitsOnChangeCallback takes a callback function that will be called with the new and old values
// of limits when the go_max_procs value changes. A change of the other limits does not call it, and the
// callback values do not track the CPU limit.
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
