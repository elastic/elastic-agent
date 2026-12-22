// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"strings"
)

// Replaced in tests.
var (
	findUID          = FindUID
	isServiceAccount = IsServiceAccount
)

// ValidateServiceUser checks that the service can run as the given user. It only reads, so it can be called
// before anything is changed.
//
// A domain account is accepted with a password, or without one when it is a group managed service account (gMSA)
// installed on this host. Whether the characters of a name are valid is left to the account lookup.
func ValidateServiceUser(username string, password string) error {
	if username == "" {
		return nil
	}

	if !strings.Contains(username, `\`) {
		// local account
		if password != "" {
			return fmt.Errorf(`user %q must be in the DOMAIN\name format to be used with a password`, username)
		}
		return nil
	}

	if !isDomainAccount(username) {
		return fmt.Errorf(`user %q is not in the DOMAIN\name format`, username)
	}

	if _, err := findUID(username); err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return fmt.Errorf("%w: %s", ErrUserNotFound, username)
		}
		return fmt.Errorf("failed to look up user %s: %w", username, err)
	}

	if password != "" {
		return nil
	}

	gmsa, err := isServiceAccount(username)
	if err != nil {
		return fmt.Errorf("failed to check if user %s is a managed service account: %w", username, err)
	}
	if !gmsa {
		return fmt.Errorf("user %s needs --password, because it is not a group managed service account (gMSA) installed on this host (see Install-ADServiceAccount)", username)
	}
	return nil
}

// isDomainAccount returns true for DOMAIN\name: one backslash with a name on both sides.
func isDomainAccount(name string) bool {
	domain, account, found := strings.Cut(name, `\`)
	return found && domain != "" && account != "" && !strings.Contains(account, `\`)
}
