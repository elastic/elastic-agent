// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package azureidentityfederationextension // import "github.com/elastic/elastic-agent/internal/edot/extensions/azureidentityfederationextension"

import (
	"context"
	"errors"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.uber.org/zap"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/beats/v7/x-pack/libbeat/common/identityfederation"
)

// entraAudience is the audience requested for the token. Microsoft Entra requires
// it on the federated identity credential.
const entraAudience = "api://AzureADTokenExchange"

var errNotStarted = errors.New("the extension must be started before it can issue tokens")

// azureIdentityFederationExtension implements azcore.TokenCredential, the interface
// Azure-SDK-based components (for example the azuremonitor receiver) expect from the
// extension named in their auth.authenticator option.
type azureIdentityFederationExtension struct {
	cfg    *Config
	logger *zap.Logger
	// credentialOptions is nil outside tests, which use it to reach a stubbed
	// Microsoft Entra endpoint.
	credentialOptions *azidentity.ClientAssertionCredentialOptions
	cred              azcore.TokenCredential
}

var (
	_ extension.Extension    = (*azureIdentityFederationExtension)(nil)
	_ azcore.TokenCredential = (*azureIdentityFederationExtension)(nil)
)

func newExtension(cfg *Config, logger *zap.Logger) *azureIdentityFederationExtension {
	return &azureIdentityFederationExtension{cfg: cfg, logger: logger}
}

// Start builds the credential. Nothing is fetched here: tokens are resolved on
// first use.
func (e *azureIdentityFederationExtension) Start(context.Context, component.Host) error {
	issuer, err := e.cfg.resolveIssuerSettings()
	if err != nil {
		return err
	}

	beatsLogger, err := logp.NewZapLogger(e.logger)
	if err != nil {
		return fmt.Errorf("wrapping the collector logger: %w", err)
	}
	tokenSource, err := identityfederation.NewWIITokenSource(issuer.issuerURL, issuer.certFile, issuer.keyFile, entraAudience, beatsLogger)
	if err != nil {
		return fmt.Errorf("configuring the token source: %w", err)
	}

	// The token source caches the token and refreshes it before it expires, so the
	// assertion is read from it on every exchange rather than captured once.
	getAssertion := func(context.Context) (string, error) {
		token, err := tokenSource.GetIdentityToken()
		if err != nil {
			return "", err
		}
		return string(token), nil
	}
	cred, err := azidentity.NewClientAssertionCredential(e.cfg.TenantID, e.cfg.ClientID, getAssertion, e.credentialOptions)
	if err != nil {
		return fmt.Errorf("creating the Azure credential: %w", err)
	}
	e.cred = cred

	e.logger.Info("Resolving Azure credentials through Identity Federation",
		zap.String("tenant_id", e.cfg.TenantID),
		zap.String("client_id", e.cfg.ClientID),
		zap.String("issuer_url", issuer.issuerURL),
	)
	return nil
}

func (e *azureIdentityFederationExtension) Shutdown(context.Context) error {
	return nil
}

// GetToken implements azcore.TokenCredential. It is only valid after the extension
// has been started.
func (e *azureIdentityFederationExtension) GetToken(ctx context.Context, options policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if e.cred == nil {
		return azcore.AccessToken{}, errNotStarted
	}
	return e.cred.GetToken(ctx, options)
}
