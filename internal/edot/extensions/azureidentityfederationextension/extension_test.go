// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package azureidentityfederationextension

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/open-telemetry/opentelemetry-collector-contrib/receiver/azuremonitorreceiver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.uber.org/zap"

	"github.com/elastic/beats/v7/x-pack/libbeat/common/identityfederation"
)

const (
	testTenantID = "00000000-0000-0000-0000-000000000000"
	testClientID = "11111111-1111-1111-1111-111111111111"
	testScope    = "https://management.azure.com/.default"
	testSubID    = "22222222-2222-2222-2222-222222222222"
	testJWT      = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwcm9qZWN0OnRlc3QifQ.signature"
)

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name     string
		cfg      Config
		wantErrs []error
	}{
		{name: "missing tenant_id and client_id", cfg: Config{}, wantErrs: []error{errMissingTenantID, errMissingClientID}},
		{name: "missing tenant_id", cfg: Config{ClientID: testClientID}, wantErrs: []error{errMissingTenantID}},
		{name: "missing client_id", cfg: Config{TenantID: testTenantID}, wantErrs: []error{errMissingClientID}},
		{name: "valid", cfg: Config{TenantID: testTenantID, ClientID: testClientID}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if len(tc.wantErrs) == 0 {
				require.NoError(t, err)
				return
			}
			for _, wantErr := range tc.wantErrs {
				require.ErrorIs(t, err, wantErr)
			}
		})
	}
}

func TestResolveIssuerSettings(t *testing.T) {
	t.Run("falls back to the environment", func(t *testing.T) {
		t.Setenv(identityfederation.WIIIssuerURLEnvVar, "https://wii.example.com")
		t.Setenv(identityfederation.WIISSLCertFileEnvVar, "/env/client.crt")
		t.Setenv(identityfederation.WIISSLKeyFileEnvVar, "/env/client.key")

		got, err := validConfig().resolveIssuerSettings()
		require.NoError(t, err)
		assert.Equal(t, issuerSettings{issuerURL: "https://wii.example.com", certFile: "/env/client.crt", keyFile: "/env/client.key"}, got)
	})

	t.Run("explicit configuration wins over the environment", func(t *testing.T) {
		t.Setenv(identityfederation.WIIIssuerURLEnvVar, "https://wii.example.com")
		t.Setenv(identityfederation.WIISSLCertFileEnvVar, "/env/client.crt")
		t.Setenv(identityfederation.WIISSLKeyFileEnvVar, "/env/client.key")

		cfg := validConfig()
		cfg.IssuerURL = "https://wii.override"
		cfg.CertFile = "/cfg/client.crt"
		cfg.KeyFile = "/cfg/client.key"
		got, err := cfg.resolveIssuerSettings()
		require.NoError(t, err)
		assert.Equal(t, issuerSettings{issuerURL: "https://wii.override", certFile: "/cfg/client.crt", keyFile: "/cfg/client.key"}, got)
	})

	t.Run("missing issuer URL", func(t *testing.T) {
		clearWIIEnv(t)
		cfg := validConfig()
		cfg.CertFile = "/cfg/client.crt"
		cfg.KeyFile = "/cfg/client.key"
		_, err := cfg.resolveIssuerSettings()
		require.ErrorIs(t, err, errMissingIssuerURL)
	})

	t.Run("missing client certificate", func(t *testing.T) {
		clearWIIEnv(t)
		cfg := validConfig()
		cfg.IssuerURL = "https://wii.example.com"
		cfg.CertFile = "/cfg/client.crt"
		_, err := cfg.resolveIssuerSettings()
		require.ErrorIs(t, err, errMissingClientCerts)
	})
}

func TestFactoryLifecycle(t *testing.T) {
	t.Setenv(identityfederation.WIIIssuerURLEnvVar, "https://wii.example.com")
	t.Setenv(identityfederation.WIISSLCertFileEnvVar, "/env/client.crt")
	t.Setenv(identityfederation.WIISSLKeyFileEnvVar, "/env/client.key")

	factory := NewFactory()
	cfg := factory.CreateDefaultConfig().(*Config)
	cfg.TenantID = testTenantID
	cfg.ClientID = testClientID
	require.NoError(t, cfg.Validate())
	settings := extension.Settings{
		ID:                component.NewID(factory.Type()),
		TelemetrySettings: componenttest.NewNopTelemetrySettings(),
		BuildInfo:         component.NewDefaultBuildInfo(),
	}

	ext, err := factory.Create(t.Context(), settings, cfg)
	require.NoError(t, err)
	// The azuremonitor receiver looks the extension up by ID and requires it to be
	// an azcore.TokenCredential.
	require.Implements(t, (*azcore.TokenCredential)(nil), ext)
	require.NoError(t, ext.Start(t.Context(), componenttest.NewNopHost()))
	require.NoError(t, ext.Shutdown(t.Context()))
}

func TestGetTokenBeforeStart(t *testing.T) {
	ext := newExtension(validConfig(), zap.NewNop())
	_, err := ext.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{testScope}})
	require.ErrorIs(t, err, errNotStarted)
}

func TestStartFailsWithoutIssuer(t *testing.T) {
	clearWIIEnv(t)
	ext := newExtension(validConfig(), zap.NewNop())
	err := ext.Start(t.Context(), componenttest.NewNopHost())
	require.ErrorIs(t, err, errMissingIssuerURL)

	_, err = ext.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{testScope}})
	require.ErrorIs(t, err, errNotStarted)
}

func TestStartRejectsInvalidIssuerURL(t *testing.T) {
	clearWIIEnv(t)
	cfg := validConfig()
	cfg.IssuerURL = "http://wii.example.com"
	cfg.CertFile = "/cfg/client.crt"
	cfg.KeyFile = "/cfg/client.key"
	err := newExtension(cfg, zap.NewNop()).Start(t.Context(), componenttest.NewNopHost())
	require.ErrorContains(t, err, "must use the https scheme")
}

func TestStartRejectsInvalidTenantID(t *testing.T) {
	clearWIIEnv(t)
	cfg := &Config{TenantID: "not a tenant/id", ClientID: testClientID, IssuerURL: "https://wii.example.com", CertFile: "/cfg/client.crt", KeyFile: "/cfg/client.key"}
	err := newExtension(cfg, zap.NewNop()).Start(t.Context(), componenttest.NewNopHost())
	require.ErrorContains(t, err, "creating the Azure credential")
}

// TestExchangesWorkloadIdentityForAzureToken runs the full chain against a fake mTLS
// issuer and a stubbed Microsoft Entra token endpoint: the issued token must be
// presented verbatim as the client assertion for the configured tenant and client,
// and the resulting access token must be cached.
func TestExchangesWorkloadIdentityForAzureToken(t *testing.T) {
	pki := newTestPKI(t)

	var issuerCalls atomic.Int32
	issuer := newIssuerServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		issuerCalls.Add(1)
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/token", r.URL.Path)
		var body struct {
			Aud string `json:"aud"`
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, entraAudience, body.Aud)
		if assert.NotEmpty(t, r.TLS.PeerCertificates, "the issuer must receive the client certificate") {
			assert.Equal(t, "wii-test-client", r.TLS.PeerCertificates[0].Subject.CommonName)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(tokenResponse(testJWT, time.Now().Add(time.Hour)))
	})

	var entraCalls atomic.Int32
	entra := newEntraServer(t, func(w http.ResponseWriter, r *http.Request) {
		entraCalls.Add(1)
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "client_credentials", r.PostForm.Get("grant_type"))
		assert.Equal(t, testClientID, r.PostForm.Get("client_id"))
		assert.Equal(t, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", r.PostForm.Get("client_assertion_type"))
		assert.Equal(t, testJWT, r.PostForm.Get("client_assertion"))
		assert.Empty(t, r.PostForm.Get("client_secret"), "the federated flow must not send a client secret")
		// The Azure SDK adds the OpenID Connect scopes to the one requested.
		assert.Contains(t, strings.Fields(r.PostForm.Get("scope")), testScope)

		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "azure-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	})

	// Issuer settings from the environment.
	t.Setenv(identityfederation.WIIIssuerURLEnvVar, issuer.URL)
	t.Setenv(identityfederation.WIISSLCertFileEnvVar, pki.clientCertFile)
	t.Setenv(identityfederation.WIISSLKeyFileEnvVar, pki.clientKeyFile)
	t.Setenv(identityfederation.WIISSLCAFileEnvVar, pki.caFile)

	cfg := validConfig()
	require.NoError(t, cfg.Validate())
	ext := newExtension(cfg, zap.NewNop())
	ext.credentialOptions = entraCredentialOptions(entra)
	require.NoError(t, ext.Start(t.Context(), componenttest.NewNopHost()))

	// Nothing is fetched until a token is requested.
	assert.Equal(t, int32(0), issuerCalls.Load())
	assert.Equal(t, int32(0), entraCalls.Load())

	options := policy.TokenRequestOptions{Scopes: []string{testScope}}
	token, err := ext.GetToken(t.Context(), options)
	require.NoError(t, err)
	assert.Equal(t, "azure-access-token", token.Token)
	assert.WithinDuration(t, time.Now().Add(time.Hour), token.ExpiresOn, time.Minute)

	// The access token is cached until it nears expiry: no second issuer or Entra
	// round trip.
	_, err = ext.GetToken(t.Context(), options)
	require.NoError(t, err)
	assert.Equal(t, int32(1), issuerCalls.Load())
	assert.Equal(t, int32(1), entraCalls.Load())

	require.NoError(t, ext.Shutdown(t.Context()))
}

// TestAzureMonitorReceiverAcceptsExtension pins the contract with the azure_monitor
// receiver, which resolves the extension named in auth.authenticator when it starts
// and requires it to be an azcore.TokenCredential.
func TestAzureMonitorReceiverAcceptsExtension(t *testing.T) {
	// Nothing is fetched at start, so these only have to be well formed.
	t.Setenv(identityfederation.WIIIssuerURLEnvVar, "https://wii.example.com")
	t.Setenv(identityfederation.WIISSLCertFileEnvVar, "/env/client.crt")
	t.Setenv(identityfederation.WIISSLKeyFileEnvVar, "/env/client.key")

	for _, useBatchAPI := range []bool{false, true} {
		t.Run(fmt.Sprintf("use_batch_api=%t", useBatchAPI), func(t *testing.T) {
			extID := component.NewID(NewFactory().Type())
			ext := newExtension(validConfig(), zap.NewNop())
			require.NoError(t, ext.Start(t.Context(), componenttest.NewNopHost()))
			host := extensionsHost{
				Host:       componenttest.NewNopHost(),
				extensions: map[component.ID]component.Component{extID: ext},
			}

			factory := azuremonitorreceiver.NewFactory()
			cfg := factory.CreateDefaultConfig().(*azuremonitorreceiver.Config)
			cfg.Authentication = &azuremonitorreceiver.AuthConfig{AuthenticatorID: extID}
			cfg.SubscriptionIDs = []string{testSubID}
			cfg.UseBatchAPI = useBatchAPI
			// Keep the first scrape from running: only start is under test.
			cfg.ControllerConfig.InitialDelay = time.Hour
			require.NoError(t, cfg.Validate())

			rcv, err := factory.CreateMetrics(t.Context(), receivertest.NewNopSettings(factory.Type()), cfg, consumertest.NewNop())
			require.NoError(t, err)
			require.NoError(t, rcv.Start(t.Context(), host))
			require.NoError(t, rcv.Shutdown(t.Context()))
			require.NoError(t, ext.Shutdown(t.Context()))
		})
	}
}

// extensionsHost is a component.Host that exposes a fixed set of extensions.
type extensionsHost struct {
	component.Host
	extensions map[component.ID]component.Component
}

func (h extensionsHost) GetExtensions() map[component.ID]component.Component {
	return h.extensions
}

// TestIssuerFailureSurfacesFromGetToken checks that a token the issuer refuses to
// issue fails the request instead of reaching Microsoft Entra.
func TestIssuerFailureSurfacesFromGetToken(t *testing.T) {
	pki := newTestPKI(t)
	issuer := newIssuerServer(t, pki, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	var entraCalls atomic.Int32
	entra := newEntraServer(t, func(w http.ResponseWriter, _ *http.Request) {
		entraCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})

	t.Setenv(identityfederation.WIIIssuerURLEnvVar, issuer.URL)
	t.Setenv(identityfederation.WIISSLCertFileEnvVar, pki.clientCertFile)
	t.Setenv(identityfederation.WIISSLKeyFileEnvVar, pki.clientKeyFile)
	t.Setenv(identityfederation.WIISSLCAFileEnvVar, pki.caFile)

	ext := newExtension(validConfig(), zap.NewNop())
	ext.credentialOptions = entraCredentialOptions(entra)
	require.NoError(t, ext.Start(t.Context(), componenttest.NewNopHost()))

	_, err := ext.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{testScope}})
	require.ErrorContains(t, err, "workload-identity issuer returned HTTP 403")
	assert.Equal(t, int32(0), entraCalls.Load(), "no assertion means nothing to exchange")
}

func validConfig() *Config {
	return &Config{TenantID: testTenantID, ClientID: testClientID}
}

func clearWIIEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		identityfederation.WIIIssuerURLEnvVar,
		identityfederation.WIISSLCertFileEnvVar,
		identityfederation.WIISSLKeyFileEnvVar,
		identityfederation.WIISSLCAFileEnvVar,
	} {
		t.Setenv(name, "")
	}
}

func tokenResponse(token string, expiresAt time.Time) []byte {
	body, _ := json.Marshal(map[string]any{"token": token, "expires_at": expiresAt.Unix()})
	return body
}

// newEntraServer starts a stub of the Microsoft Entra endpoints the credential
// uses for testTenantID: OpenID discovery, and the token endpoint served by
// tokenHandler.
func newEntraServer(t *testing.T, tokenHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/" + testTenantID + "/v2.0/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 srv.URL + "/" + testTenantID + "/v2.0",
				"authorization_endpoint": srv.URL + "/" + testTenantID + "/oauth2/v2.0/authorize",
				"token_endpoint":         srv.URL + "/" + testTenantID + "/oauth2/v2.0/token",
			})
		case "/" + testTenantID + "/oauth2/v2.0/token":
			tokenHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// entraCredentialOptions points the credential at the stub instead of the public
// Microsoft Entra authority.
func entraCredentialOptions(entra *httptest.Server) *azidentity.ClientAssertionCredentialOptions {
	return &azidentity.ClientAssertionCredentialOptions{
		ClientOptions: azcore.ClientOptions{
			Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: entra.URL + "/"},
			Transport: entra.Client(),
		},
		DisableInstanceDiscovery: true,
	}
}

// testPKI holds a throwaway CA with one server leaf (for the fake issuer) and one
// client leaf written to disk (for the client certificate).
type testPKI struct {
	serverTLS      *tls.Config
	caFile         string
	clientCertFile string
	clientKeyFile  string
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wii-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	newLeaf := func(serial int64, cn string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		require.NoError(t, err)
		keyDER, err := x509.MarshalECPrivateKey(key)
		require.NoError(t, err)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)
		return cert, certPEM, keyPEM
	}
	serverCert, _, _ := newLeaf(2, "wii-test-server", x509.ExtKeyUsageServerAuth)
	_, clientCertPEM, clientKeyPEM := newLeaf(3, "wii-test-client", x509.ExtKeyUsageClientAuth)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "wii-client.crt")
	keyFile := filepath.Join(dir, "wii-client.key")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))
	require.NoError(t, os.WriteFile(certFile, clientCertPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, clientKeyPEM, 0o600))

	clientPool := x509.NewCertPool()
	clientPool.AddCert(caCert)
	return testPKI{
		serverTLS: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientPool,
			MinVersion:   tls.VersionTLS12,
		},
		caFile:         caFile,
		clientCertFile: certFile,
		clientKeyFile:  keyFile,
	}
}

// newIssuerServer starts a fake token issuer that requires the client
// certificate issued by the test CA.
func newIssuerServer(t *testing.T, pki testPKI, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = pki.serverTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
