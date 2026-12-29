// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package install

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/pkg/utils"
)

// GetDesiredUser retrieves user and group names as configured in a service file
// on windows it is a no-op
func GetDesiredUser() (string, string, error) { return "", "", nil }

func serviceConfig() (mgr.Config, error) {
	m, err := mgr.Connect()
	if err != nil {
		return mgr.Config{}, fmt.Errorf("failed to connect to windows service manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	serviceName := paths.ServiceName()
	svc, err := m.OpenService(serviceName)
	if err != nil {
		return mgr.Config{}, fmt.Errorf("failed to open windows service %q: %w", serviceName, err)
	}
	defer svc.Close()

	cfg, err := svc.Config()
	if err != nil {
		return mgr.Config{}, fmt.Errorf("failed to retrieve service config: %w", err)
	}

	return cfg, nil
}

// UninstallExecutablePath returns the installed executable for the uninstall
// error, or an empty string if the service path cannot be determined.
func UninstallExecutablePath() string {
	// paths.Top() can point to the extracted archive that launched uninstall.
	cfg, err := serviceConfig()
	if err != nil {
		return ""
	}
	return serviceExecutablePath(cfg.BinaryPathName)
}

func serviceExecutablePath(commandLine string) string {
	args, err := windows.DecomposeCommandLine(commandLine)
	if err != nil || len(args) == 0 || !filepath.IsAbs(args[0]) || !strings.EqualFold(filepath.Base(args[0]), paths.BinaryName) {
		return ""
	}
	return args[0]
}

// GetServiceUsername returns the username configured for the Elastic Agent Windows service.
// Returns empty string for privileged (LocalSystem) installs.
func GetServiceUsername() (string, error) {
	cfg, err := serviceConfig()
	if err != nil {
		return "", err
	}

	// strip the ".\" prefix that SCM adds to local accounts to return the raw username
	username := strings.TrimPrefix(cfg.ServiceStartName, `.\`)

	// LocalSystem is the privileged default; return empty to indicate no specific user
	if username == "LocalSystem" || username == "" {
		return "", nil
	}

	return username, nil
}

func withPassword(password string) serviceOpt {
	return func(opts *serviceOpts) {
		opts.Password = password
	}
}

// changeUser changes user associated with a service without reinstalling the service itself
func changeUser(topPath string, ownership utils.FileOwner, username string, groupName string, password string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("failed to connect to windows service manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()

	serviceName := paths.ServiceName()
	svc, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("failed to open windows service %q: %w", serviceName, err)
	}
	defer svc.Close()

	// always read current config first and then apply modifications to it.
	// it does not work in a way PS sc edit works where it's enough to apply
	// modifications only.
	// beware that due to bug (or way of implementation) in x/sys empty string
	// does not mean empty string but nil, hence no change in value.
	// default values for integers does not result in nil (and no change action) but in invalid values.
	// we don't support empty password for custom user and for system user it should
	// ignore password setting so this should be fine.
	curCfg, err := svc.Config()
	if err != nil {
		return fmt.Errorf("failed to retrieve current service config: %w", err)
	}

	curCfg.ServiceStartName = serviceStartName(username)
	curCfg.Password = servicePassword(username, password)

	err = svc.UpdateConfig(curCfg)
	if err != nil {
		return fmt.Errorf("failed to update config from %v: %w", curCfg, err)
	}

	err = configureServicePermissions(ownership)
	if err != nil {
		return fmt.Errorf("failed to configure service permissions (%s) from %v: %w", paths.ServiceName(), curCfg, err)
	}

	return nil
}

func serviceStartName(username string) string {
	if len(username) == 0 {
		return `.\LocalSystem`
	}

	return username
}

func servicePassword(username, password string) string {
	if len(username) == 0 {
		// in case of LocalSystem password should be ignored,
		// reset to empty string just to be sure
		return ""
	}
	return password
}
