// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips && darwin

package beats

import "github.com/spf13/cobra"

func addOsquerybeatCommand(*cobra.Command) {
	// osquerybeat has no FIPS build for darwin, so there is no osquery
	// extension to package and the command would not be able to run.
}
