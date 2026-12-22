// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package install

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithServiceOption(t *testing.T) {
	testCases := []struct {
		name                string
		groupName           string
		password            string
		expectedServiceOpts []serviceOpt
		expectedError       string
	}{
		{"", "", "", []serviceOpt{}, ""},
		{"nonDomainUsername", "", "changeme", []serviceOpt{}, `is not in the DOMAIN\name format`},
		{`domain\username`, "", "changeme", []serviceOpt{withUserGroup(`domain\username`, ""), withPassword("changeme")}, ""},
		{`domain\username`, "group", "changeme", []serviceOpt{withUserGroup(`domain\username`, "group"), withPassword("changeme")}, ""},
		// characters the old regex rejected: `_` in the account, `-` in the domain
		{`CORP\svc_elastic`, "", "changeme", []serviceOpt{withUserGroup(`CORP\svc_elastic`, ""), withPassword("changeme")}, ""},
		{`corp-ad\user`, "group", "changeme", []serviceOpt{withUserGroup(`corp-ad\user`, "group"), withPassword("changeme")}, ""},
		// gMSA: a domain account without a password keeps its name (no `.\` prefix) and sets no password
		{`CORP\gmsa$`, "", "", []serviceOpt{withUserGroup(`CORP\gmsa$`, "")}, ""},
		{`CORP\gmsa$`, "group", "", []serviceOpt{withUserGroup(`CORP\gmsa$`, "group")}, ""},
	}

	for i, tc := range testCases {
		t.Run(
			fmt.Sprintf("test case #%d: %s:%s:%s", i, tc.name, tc.groupName, tc.password),
			func(t *testing.T) {
				opts, err := withServiceOptions(tc.name, tc.groupName, tc.password)

				if tc.expectedError != "" {
					assert.True(t, strings.Contains(err.Error(), tc.expectedError))
				}

				assert.Equal(t, len(tc.expectedServiceOpts), len(opts))
				expected := serviceOpts{}
				actual := serviceOpts{}
				for _, opt := range tc.expectedServiceOpts {
					opt(&expected)
				}

				for _, opt := range opts {
					opt(&actual)
				}

				assert.EqualExportedValues(t, expected, actual)
			})
	}
}
