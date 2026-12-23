// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build darwin

package vault

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// TestCSSMStructLayout verifies the Go mirrors of the CSSM structures match the
// layout of the C structures in the Security framework headers (sizes and
// offsets taken from the compiler for darwin/amd64 and darwin/arm64).
func TestCSSMStructLayout(t *testing.T) {
	require.EqualValues(t, 12, unsafe.Sizeof(cssmACLProcessSubjectSelector{}))
	require.EqualValues(t, 24, unsafe.Sizeof(cssmList{}))
	require.EqualValues(t, 40, unsafe.Sizeof(cssmListElement{}))
	require.EqualValues(t, 8, unsafe.Offsetof(cssmListElement{}.WordID))
	require.EqualValues(t, 12, unsafe.Offsetof(cssmListElement{}.ElementType))
	require.EqualValues(t, 16, unsafe.Offsetof(cssmListElement{}.Word))
	require.EqualValues(t, 32, unsafe.Sizeof(cssmACLOwnerPrototype{}))
	require.EqualValues(t, 24, unsafe.Offsetof(cssmACLOwnerPrototype{}.Delegate))
	require.EqualValues(t, 16, unsafe.Sizeof(cssmAuthorizationGroup{}))
	require.EqualValues(t, 152, unsafe.Sizeof(cssmACLEntryPrototype{}))
	require.EqualValues(t, 32, unsafe.Offsetof(cssmACLEntryPrototype{}.Authorization))
	require.EqualValues(t, 48, unsafe.Offsetof(cssmACLEntryPrototype{}.TimeRange))
	require.EqualValues(t, 80, unsafe.Offsetof(cssmACLEntryPrototype{}.EntryTag))
	require.EqualValues(t, 160, unsafe.Sizeof(cssmACLEntryInfo{}))
	require.EqualValues(t, 152, unsafe.Offsetof(cssmACLEntryInfo{}.EntryHandle))
	require.EqualValues(t, 16, unsafe.Sizeof(secKeychainAttribute{}))
	require.EqualValues(t, 16, unsafe.Sizeof(secKeychainAttributeList{}))
}

func TestKeychainAPILoadsAndCreatesAccess(t *testing.T) {
	api, err := loadKeychainAPI()
	require.NoError(t, err)

	var access uintptr
	status := api.createAccessWithUID(0, &access)
	require.NoError(t, api.statusToError(status))
	require.NotZero(t, access)
	api.cfRelease(access)

	err = api.statusToError(errSecItemNotFound)
	require.Error(t, err)
	require.Contains(t, err.Error(), "-25300")
}
