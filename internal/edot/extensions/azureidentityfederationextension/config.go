// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package azureidentityfederationextension // import "github.com/elastic/elastic-agent/internal/edot/extensions/azureidentityfederationextension"

import (
	"errors"
	"fmt"
	"os"

	"go.opentelemetry.io/collector/component"

	"github.com/elastic/beats/v7/x-pack/libbeat/common/identityfederation"
)

// Config stores the configuration for the Azure Identity Federation extension. Only
// tenant_id and client_id are required; the issuer settings default to environment
// variables.
type Config struct {
	// TenantID is the Microsoft Entra tenant that holds the identity. Required.
	TenantID string `mapstructure:"tenant_id"`
	// ClientID is the client ID of the app registration or user-assigned managed
	// identity that carries the federated identity credential. Required.
	ClientID string `mapstructure:"client_id"`

	// IssuerURL is the base URL of the token issuer.
	// Env fallback: WORKLOAD_IDENTITY_ISSUER_URL
	IssuerURL string `mapstructure:"issuer_url"`
	// CertFile is the PEM client certificate presented to the issuer.
	// Env fallback: WORKLOAD_IDENTITY_SSL_CERT_FILE
	CertFile string `mapstructure:"cert_file"`
	// KeyFile is the PEM private key of CertFile.
	// Env fallback: WORKLOAD_IDENTITY_SSL_KEY_FILE
	KeyFile string `mapstructure:"key_file"`
}

var _ component.Config = (*Config)(nil)

var (
	errMissingTenantID    = errors.New("tenant_id must be set")
	errMissingClientID    = errors.New("client_id must be set")
	errMissingIssuerURL   = fmt.Errorf("the issuer URL must be set with issuer_url or the %s environment variable", identityfederation.WIIIssuerURLEnvVar)
	errMissingClientCerts = fmt.Errorf("the client certificate and key must be set with cert_file and key_file or the %s and %s environment variables", identityfederation.WIISSLCertFileEnvVar, identityfederation.WIISSLKeyFileEnvVar)
)

// Validate checks the static configuration; issuer settings are resolved at Start.
func (cfg *Config) Validate() error {
	var errs []error
	if cfg.TenantID == "" {
		errs = append(errs, errMissingTenantID)
	}
	if cfg.ClientID == "" {
		errs = append(errs, errMissingClientID)
	}
	return errors.Join(errs...)
}

// issuerSettings is the resolved issuer client configuration.
type issuerSettings struct {
	issuerURL string
	certFile  string
	keyFile   string
}

// resolveIssuerSettings merges the configuration with the environment; explicit
// configuration wins.
func (cfg *Config) resolveIssuerSettings() (issuerSettings, error) {
	s := issuerSettings{
		issuerURL: firstNonEmpty(cfg.IssuerURL, os.Getenv(identityfederation.WIIIssuerURLEnvVar)),
		certFile:  firstNonEmpty(cfg.CertFile, os.Getenv(identityfederation.WIISSLCertFileEnvVar)),
		keyFile:   firstNonEmpty(cfg.KeyFile, os.Getenv(identityfederation.WIISSLKeyFileEnvVar)),
	}
	if s.issuerURL == "" {
		return issuerSettings{}, errMissingIssuerURL
	}
	if s.certFile == "" || s.keyFile == "" {
		return issuerSettings{}, errMissingClientCerts
	}
	return s, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
