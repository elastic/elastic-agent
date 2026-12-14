// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !requirefips || !darwin

package components

import (
	"go.opentelemetry.io/collector/receiver"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"

	osqreceiver "github.com/elastic/beats/v7/x-pack/osquerybeat/osqreceiver"
)

func addOsquerybeatReceiver(receivers []receiver.Factory) []receiver.Factory {
	return append(receivers,
		osqreceiver.NewFactoryWithSettings(osqreceiver.Settings{Home: paths.Components(), Data: paths.Data()}),
	)
}
