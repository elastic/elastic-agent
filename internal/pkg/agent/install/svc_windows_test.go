// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package install

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClearsServicePassword(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
		want     bool
	}{
		{name: "privileged (LocalSystem)", username: "", password: "", want: false},
		{name: "local user with the generated password", username: `.\elastic-agent-user`, password: "generated", want: false},
		{name: "domain user with a password", username: `CORP\svc`, password: "pw", want: false},
		// the stored password of the previous user must not stay when switching to a gMSA
		{name: "gMSA", username: `CORP\gmsa$`, password: "", want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, clearsServicePassword(tc.username, tc.password))
		})
	}
}
