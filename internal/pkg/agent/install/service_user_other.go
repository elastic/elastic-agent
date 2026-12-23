// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package install

// ValidateServiceUser does nothing outside of Windows.
func ValidateServiceUser(_ string, _ string) error {
	return nil
}
