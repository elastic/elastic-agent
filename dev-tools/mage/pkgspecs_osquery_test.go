// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package mage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFIPSSpecs_osquery_files(t *testing.T) {
	pkgs, err := LoadSpecs("../packaging/packages.yml")
	require.NoError(t, err, "loading package specs")

	// Osquery is in the FIPS packages for linux and windows, but not for
	// darwin, where osquerybeat has no FIPS build, nor in the cloud image,
	// which does not contain osquery in the non-FIPS build either.
	tests := []struct {
		spec    string
		os      string
		variant string
		want    bool
	}{
		{spec: "elastic_agent_packaging", os: "linux", want: true},
		{spec: "elastic_agent_packaging", os: "windows", want: true},
		{spec: "elastic_agent_packaging", os: "darwin", want: false},
		{spec: "elastic_agent_packaging", os: "linux", variant: "basic", want: true},
		{spec: "elastic_agent_packaging", os: "linux", variant: "cloud", want: false},
		{spec: "elastic_agent_core", os: "linux", want: true},
		{spec: "elastic_agent_core", os: "windows", want: true},
		{spec: "elastic_agent_core", os: "darwin", want: false},
	}

	for _, tc := range tests {
		found := 0
		for _, s := range pkgs[tc.spec] {
			if !s.Spec.FIPS || s.OS != tc.os {
				continue
			}
			if tc.variant != "" && s.Spec.DockerVariant.String() != tc.variant {
				continue
			}
			if tc.variant == "" && s.Spec.DockerVariant != Undefined {
				continue
			}
			found++
			hasOsqueryd := false
			for name := range s.Spec.Files {
				if strings.Contains(name, "osqueryd") || strings.Contains(name, "osquery.app") {
					hasOsqueryd = true
				}
			}
			require.Equal(t, tc.want, hasOsqueryd, "%s %s %q FIPS spec: osqueryd present", tc.spec, tc.os, tc.variant)
		}
		require.NotZero(t, found, "no FIPS spec found for %s %s %q", tc.spec, tc.os, tc.variant)
	}
}
