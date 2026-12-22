// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package install

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateServiceUser(t *testing.T) {
	errLookup := errors.New("lookup failed")
	errNetApi := errors.New("netapi failed")

	tests := []struct {
		name      string
		username  string
		password  string
		uidErr    error // returned by the stubbed findUID
		isGMSA    bool  // returned by the stubbed isServiceAccount
		gmsaErr   error
		wantErr   string
		wantErrIs error
		// an early rejection must not look the account up
		wantNoLookup bool
	}{
		{name: "privileged install has no user", username: "", wantNoLookup: true},
		{name: "local account, no password", username: "elastic-agent-user", wantNoLookup: true},
		{name: "password with a local account name", username: "localuser", password: "pw", wantErr: "DOMAIN", wantNoLookup: true},
		{name: "more than one backslash", username: `a\b\c`, wantErr: "DOMAIN", wantNoLookup: true},
		{name: "empty domain", username: `\name`, password: "pw", wantErr: "DOMAIN", wantNoLookup: true},
		{name: "empty account", username: `DOMAIN\`, password: "pw", wantErr: "DOMAIN", wantNoLookup: true},
		{name: "domain account with password", username: `CORP\svc_elastic`, password: "pw"},
		{name: "hyphen in the domain with password", username: `corp-ad\user`, password: "pw"},
		{name: "gMSA without password", username: `CORP\gmsa$`, isGMSA: true},
		{name: "account not found", username: `CORP\missing`, password: "pw", uidErr: ErrUserNotFound, wantErr: `CORP\missing`, wantErrIs: ErrUserNotFound},
		{name: "account not found, no password", username: `CORP\missing$`, uidErr: ErrUserNotFound, wantErr: `CORP\missing$`, wantErrIs: ErrUserNotFound},
		{name: "lookup error", username: `CORP\svc`, password: "pw", uidErr: errLookup, wantErr: "failed to look up", wantErrIs: errLookup},
		{name: "domain user without password is not a gMSA", username: `CORP\svc_elastic`, wantErr: "--password"},
		{name: "gMSA check fails", username: `CORP\gmsa$`, gmsaErr: errNetApi, wantErr: "failed to check", wantErrIs: errNetApi},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			prevFind, prevGMSA := findUID, isServiceAccount
			t.Cleanup(func() { findUID, isServiceAccount = prevFind, prevGMSA })
			findUID = func(string) (string, error) {
				lookups++
				return "S-1-5-21-1", tc.uidErr
			}
			isServiceAccount = func(string) (bool, error) {
				lookups++
				return tc.isGMSA, tc.gmsaErr
			}

			err := ValidateServiceUser(tc.username, tc.password)

			if tc.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
			}
			if tc.wantErrIs != nil {
				assert.ErrorIs(t, err, tc.wantErrIs)
			}
			if tc.wantNoLookup {
				assert.Zero(t, lookups)
			}
		})
	}
}

func TestValidateServiceUserSkipsGMSACheckWithPassword(t *testing.T) {
	prevFind, prevGMSA := findUID, isServiceAccount
	t.Cleanup(func() { findUID, isServiceAccount = prevFind, prevGMSA })
	findUID = func(string) (string, error) { return "S-1-5-21-1", nil }
	isServiceAccount = func(string) (bool, error) {
		t.Fatal("a domain account with a password must not be checked for being a gMSA")
		return false, nil
	}

	require.NoError(t, ValidateServiceUser(`CORP\svc_elastic`, "pw"))
}

// The user is validated before anything is changed, so a rejected user leaves the machine untouched.
func TestSwitchServiceUserValidatesFirst(t *testing.T) {
	prevFind, prevGMSA := findUID, isServiceAccount
	t.Cleanup(func() { findUID, isServiceAccount = prevFind, prevGMSA })
	findUID = func(string) (string, error) { return "S-1-5-21-1", nil }
	isServiceAccount = func(string) (bool, error) { return false, nil }

	_, err := SwitchServiceUser(t.TempDir(), noopDescriber{}, `CORP\svc_elastic`, "group", "")

	// without the check first, the real account lookup in EnsureUserAndGroup would fail with "user not found" instead
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--password")
}
