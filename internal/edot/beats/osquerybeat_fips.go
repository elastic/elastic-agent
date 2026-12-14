// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips && !darwin

package beats

import (
	"github.com/spf13/cobra"

	osquerybeat "github.com/elastic/beats/v7/x-pack/osquerybeat/cmd"
)

func addOsquerybeatCommand(cmd *cobra.Command) {
	cmd.AddCommand(prepareCommand(osquerybeat.RootCmd))
}
