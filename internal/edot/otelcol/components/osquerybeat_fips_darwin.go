// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build requirefips && darwin

package components

import "go.opentelemetry.io/collector/receiver"

func addOsquerybeatReceiver(receivers []receiver.Factory) []receiver.Factory {
	// osquerybeat has no FIPS build for darwin, so there is no osquery
	// extension to package and the receiver would not be able to start.
	return receivers
}
