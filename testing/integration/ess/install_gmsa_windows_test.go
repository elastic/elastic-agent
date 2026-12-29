// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build integration

package ess

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/elastic-agent/internal/pkg/agent/install"
	atesting "github.com/elastic/elastic-agent/pkg/testing"
	"github.com/elastic/elastic-agent/pkg/testing/define"
	"github.com/elastic/elastic-agent/pkg/testing/tools/testcontext"
	"github.com/elastic/elastic-agent/testing/installtest"
	"github.com/elastic/elastic-agent/testing/integration"
)

// These tests need a Windows host joined to an Active Directory domain. The accounts come from the
// environment, and a test is skipped when an account it needs is not set:
//
//   - TEST_GMSA_ACCOUNT: a gMSA (DOMAIN\name$) that this host may retrieve
//   - TEST_GMSA_DENIED_ACCOUNT: a gMSA (DOMAIN\name$) that this host may not retrieve
//   - TEST_DOMAIN_ACCOUNT and TEST_DOMAIN_ACCOUNT_PASSWORD: a domain user (DOMAIN\name) and its password
const (
	gmsaAccountEnv       = "TEST_GMSA_ACCOUNT"
	gmsaDeniedAccountEnv = "TEST_GMSA_DENIED_ACCOUNT"
	domainAccountEnv     = "TEST_DOMAIN_ACCOUNT"
	domainPasswordEnv    = "TEST_DOMAIN_ACCOUNT_PASSWORD" //nolint:gosec // G101: the name of an environment variable, not a credential

	// A local group that gets access to the agent files, because a domain account has no local group.
	gmsaTestGroup = "testing"
)

func requireEnv(t *testing.T, names ...string) []string {
	t.Helper()
	values := make([]string, 0, len(names))
	for _, name := range names {
		value := os.Getenv(name)
		if value == "" {
			t.Skipf("%s is not set", name)
		}
		values = append(values, value)
	}
	return values
}

func ensureLocalGroup(t *testing.T, name string) {
	t.Helper()
	_, err := install.FindGID(name)
	if errors.Is(err, install.ErrGroupNotFound) {
		_, err = install.CreateGroup(name)
	}
	require.NoError(t, err)
}

func newGMSAFixture(t *testing.T) (*atesting.Fixture, context.Context) {
	t.Helper()
	fixture, err := define.NewFixtureFromLocalBuild(t, define.Version())
	require.NoError(t, err)

	ctx, cancel := testcontext.WithDeadline(t, t.Context(), time.Now().Add(10*time.Minute))
	t.Cleanup(cancel)

	require.NoError(t, fixture.Prepare(ctx))
	return fixture, ctx
}

func requireServiceUser(t *testing.T, want string) {
	t.Helper()
	got, err := install.GetServiceUsername()
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestInstallAsGMSA(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		OS:    []define.OS{{Type: define.Windows}},
		// `elastic-agent install` needs Administrator, even though the agent runs unprivileged.
		Sudo: true,
		// It's not safe to run this test locally as it installs Elastic Agent.
		Local: false,
	})
	gmsa := requireEnv(t, gmsaAccountEnv)[0]
	ensureLocalGroup(t, gmsaTestGroup)
	fixture, ctx := newGMSAFixture(t)

	opts := atesting.InstallOpts{Force: true, Privileged: false, Username: gmsa, Group: gmsaTestGroup}
	out, err := fixture.Install(ctx, &opts)
	if err != nil {
		t.Logf("install output: %s", out)
		require.NoError(t, err)
	}

	topPath := installtest.DefaultTopPath()
	checks := &installtest.CheckOpts{
		Privileged:    false,
		Username:      gmsa,
		Group:         gmsaTestGroup,
		TargetVersion: fixture.Version(),
		TopPath:       topPath,
	}
	require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, checks))
	requireServiceUser(t, gmsa)

	t.Run("restart", func(t *testing.T) {
		require.NoError(t, install.StopService(topPath, install.DefaultStopTimeout, install.DefaultStopInterval))
		require.NoError(t, install.StartService(topPath))
		require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, checks))
	})

	fixture.PostUninstallHook(func(t *testing.T) {
		require.NoError(t, installtest.CheckUninstallSuccess(checks))
		// the account belongs to the domain, uninstall does not remove it
		_, err := install.FindUID(gmsa)
		require.NoError(t, err)
	})
}

func TestInstallAsGMSAHostMayNotRetrieve(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		OS:    []define.OS{{Type: define.Windows}},
		// `elastic-agent install` needs Administrator, even though the agent runs unprivileged.
		Sudo: true,
		// It's not safe to run this test locally as it installs Elastic Agent.
		Local: false,
	})
	denied := requireEnv(t, gmsaDeniedAccountEnv)[0]
	ensureLocalGroup(t, gmsaTestGroup)
	fixture, ctx := newGMSAFixture(t)

	opts := atesting.InstallOpts{Force: true, Privileged: false, Username: denied, Group: gmsaTestGroup}
	out, err := fixture.Install(ctx, &opts)

	require.Error(t, err)
	assert.Contains(t, string(out), "--password")
	// rejected before anything is installed
	_, err = os.Stat(installtest.DefaultTopPath())
	assert.ErrorIs(t, err, os.ErrNotExist)
	_, err = install.GetServiceUsername()
	assert.Error(t, err, "no service must exist")
}

func TestInstallWithDomainAccountPassword(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		OS:    []define.OS{{Type: define.Windows}},
		// `elastic-agent install` needs Administrator, even though the agent runs unprivileged.
		Sudo: true,
		// It's not safe to run this test locally as it installs Elastic Agent.
		Local: false,
	})
	env := requireEnv(t, domainAccountEnv, domainPasswordEnv)
	account, password := env[0], env[1]
	ensureLocalGroup(t, gmsaTestGroup)
	fixture, ctx := newGMSAFixture(t)

	opts := atesting.InstallOpts{Force: true, Privileged: false, Username: account, Group: gmsaTestGroup, Password: password}
	out, err := fixture.Install(ctx, &opts)
	if err != nil {
		t.Logf("install output: %s", out)
		require.NoError(t, err)
	}

	topPath := installtest.DefaultTopPath()
	checks := &installtest.CheckOpts{
		Privileged:    false,
		Username:      account,
		Group:         gmsaTestGroup,
		TargetVersion: fixture.Version(),
		TopPath:       topPath,
	}
	require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, checks))
	requireServiceUser(t, account)

	fixture.PostUninstallHook(func(t *testing.T) {
		require.NoError(t, installtest.CheckUninstallSuccess(checks))
	})
}

func TestSwitchBetweenGMSAAndOtherUsers(t *testing.T) {
	define.Require(t, define.Requirements{
		Group: integration.Default,
		OS:    []define.OS{{Type: define.Windows}},
		// `elastic-agent install` needs Administrator, even though the agent runs unprivileged.
		Sudo: true,
		// It's not safe to run this test locally as it installs Elastic Agent.
		Local: false,
	})
	env := requireEnv(t, gmsaAccountEnv, gmsaDeniedAccountEnv)
	gmsa, denied := env[0], env[1]
	ensureLocalGroup(t, gmsaTestGroup)
	fixture, ctx := newGMSAFixture(t)

	// start with the default unprivileged user
	out, err := fixture.Install(ctx, &atesting.InstallOpts{Force: true, Privileged: false})
	if err != nil {
		t.Logf("install output: %s", out)
		require.NoError(t, err)
	}
	topPath := installtest.DefaultTopPath()
	defaultChecks := &installtest.CheckOpts{Privileged: false, TargetVersion: fixture.Version(), TopPath: topPath}
	require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, defaultChecks))

	gmsaChecks := &installtest.CheckOpts{
		Privileged:    false,
		Username:      gmsa,
		Group:         gmsaTestGroup,
		TargetVersion: fixture.Version(),
		TopPath:       topPath,
	}

	t.Run("to the gMSA", func(t *testing.T) {
		out, err := fixture.Exec(ctx, []string{"unprivileged", "-f", "--user", gmsa, "--group", gmsaTestGroup})
		if err != nil {
			t.Logf("unprivileged output: %s", out)
			require.NoError(t, err)
		}
		require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, gmsaChecks))
		requireServiceUser(t, gmsa)
	})

	t.Run("to a gMSA the host may not retrieve is rejected and keeps the current user", func(t *testing.T) {
		out, err := fixture.Exec(ctx, []string{"unprivileged", "-f", "--user", denied, "--group", gmsaTestGroup})
		require.Error(t, err)
		assert.Contains(t, string(out), "--password")
		requireServiceUser(t, gmsa)
		require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, gmsaChecks))
	})

	t.Run("back to the default user", func(t *testing.T) {
		out, err := fixture.Exec(ctx, []string{"unprivileged", "-f"})
		if err != nil {
			t.Logf("unprivileged output: %s", out)
			require.NoError(t, err)
		}
		require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, defaultChecks))
		requireServiceUser(t, install.ElasticUsername)
	})

	t.Run("to the gMSA and then privileged", func(t *testing.T) {
		out, err := fixture.Exec(ctx, []string{"unprivileged", "-f", "--user", gmsa, "--group", gmsaTestGroup})
		if err != nil {
			t.Logf("unprivileged output: %s", out)
			require.NoError(t, err)
		}
		out, err = fixture.Exec(ctx, []string{"privileged", "-f"})
		if err != nil {
			t.Logf("privileged output: %s", out)
			require.NoError(t, err)
		}
		checks := &installtest.CheckOpts{Privileged: true, TargetVersion: fixture.Version(), TopPath: topPath}
		require.NoError(t, installtest.CheckSuccess(ctx, fixture, topPath, checks))
	})
}
