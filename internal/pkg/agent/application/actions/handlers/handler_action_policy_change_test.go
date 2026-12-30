// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package handlers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/logp"
	"github.com/elastic/beats/v7/pkg/testing/certutil"
	"github.com/elastic/beats/v7/pkg/transport/httpcommon"
	"github.com/elastic/beats/v7/pkg/transport/tlscommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/actions"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/coordinator"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/info"
	"github.com/elastic/elastic-agent/internal/pkg/agent/configuration"
	"github.com/elastic/elastic-agent/internal/pkg/agent/storage"
	"github.com/elastic/elastic-agent/internal/pkg/config"
	monitoringCfg "github.com/elastic/elastic-agent/internal/pkg/core/monitoring/config"
	noopacker "github.com/elastic/elastic-agent/internal/pkg/fleetapi/acker/noop"
	"github.com/elastic/elastic-agent/internal/pkg/fleetapi/client"
	"github.com/elastic/elastic-agent/internal/pkg/remote"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/features"
	"github.com/elastic/elastic-agent/pkg/fleetapi"
)

func TestPolicyChange(t *testing.T) {
	log, _ := logger.New("", false)
	ack := noopacker.New()

	agentInfo := &info.AgentInfo{}
	nullStore := &storage.NullStore{}

	t.Run("Receive a config change and successfully emits a raw configuration", func(t *testing.T) {
		ch := make(chan coordinator.ConfigChange, 1)

		conf := map[string]interface{}{"hello": "world"}
		action := &fleetapi.ActionPolicyChange{
			ActionID:   "abc123",
			ActionType: "POLICY_CHANGE",
			Data: fleetapi.ActionPolicyChangeData{
				Policy: conf,
			},
		}

		cfg := configuration.DefaultConfiguration()
		handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, nullStore, newStateStoreMock(), ch, defaultLogLevelSet(t))

		err := handler.Handle(context.Background(), action, ack)
		require.NoError(t, err)

		change := <-ch
		require.Equal(t, config.MustNewConfigFrom(conf), change.Config())
	})
	t.Run("Received config with $$ in inputs", func(t *testing.T) {
		ch := make(chan coordinator.ConfigChange, 1)

		conf := map[string]interface{}{
			"inputs": []interface{}{map[string]interface{}{
				"type": "key",
				"key":  "$$$$",
			}}}
		action := &fleetapi.ActionPolicyChange{
			ActionID:   "abc123",
			ActionType: "POLICY_CHANGE",
			Data: fleetapi.ActionPolicyChangeData{
				Policy: conf,
			},
		}

		cfg := configuration.DefaultConfiguration()
		handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, nullStore, newStateStoreMock(), ch, defaultLogLevelSet(t))

		err := handler.Handle(context.Background(), action, ack)
		require.NoError(t, err)

		change := <-ch
		m, err := change.Config().ToMapStr()
		require.NoError(t, err)

		require.Equal(t, conf, m)
	})
}

func TestPolicyAcked(t *testing.T) {
	log, _ := logger.New("", false)

	agentInfo := &info.AgentInfo{}
	nullStore := &storage.NullStore{}

	t.Run("Default: Config changes are ACKed", func(t *testing.T) {
		ch := make(chan coordinator.ConfigChange, 1)
		tacker := &testAcker{}

		config := map[string]interface{}{"hello": "world"}
		actionID := "abc123"
		action := &fleetapi.ActionPolicyChange{
			ActionID:   actionID,
			ActionType: "POLICY_CHANGE",
			Data: fleetapi.ActionPolicyChangeData{
				Policy: config,
			},
		}
		mockSaver := newStateStoreMock()
		// Test default FF value
		cfg := configuration.DefaultConfiguration()
		handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, nullStore, mockSaver, ch, defaultLogLevelSet(t))

		err := handler.Handle(context.Background(), action, tacker)
		require.NoError(t, err)

		change := <-ch
		require.NoError(t, change.Ack())

		actions := tacker.Items()
		assert.Len(t, actions, 1)
		assert.Equal(t, actionID, actions[0])
		mockSaver.AssertExpectations(t)
	})
	t.Run("Config change acks when forced", func(t *testing.T) {
		ch := make(chan coordinator.ConfigChange, 1)
		tacker := &testAcker{}

		config := map[string]interface{}{"hello": "world"}
		actionID := "abc123"
		action := &fleetapi.ActionPolicyChange{
			ActionID:   actionID,
			ActionType: "POLICY_CHANGE",
			Data: fleetapi.ActionPolicyChangeData{
				Policy: config,
			},
		}
		mockSaver := newStateStoreMock()

		cfg := configuration.DefaultConfiguration()
		handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, nullStore, mockSaver, ch, defaultLogLevelSet(t))
		handler.disableAckFn = func() bool { return false }

		err := handler.Handle(context.Background(), action, tacker)
		require.NoError(t, err)

		change := <-ch
		require.NoError(t, change.Ack())

		actions := tacker.Items()
		assert.Len(t, actions, 1)
		assert.Equal(t, actionID, actions[0])
		mockSaver.AssertExpectations(t)
	})
	t.Run("Config change do not ack when disabled", func(t *testing.T) {
		ch := make(chan coordinator.ConfigChange, 1)
		tacker := &testAcker{}

		config := map[string]interface{}{"hello": "world"}
		actionID := "abc123"
		action := &fleetapi.ActionPolicyChange{
			ActionID:   actionID,
			ActionType: "POLICY_CHANGE",
			Data: fleetapi.ActionPolicyChangeData{
				Policy: config,
			},
		}
		mockSaver := newStateStoreMock()

		cfg := configuration.DefaultConfiguration()
		handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, nullStore, mockSaver, ch, defaultLogLevelSet(t))
		handler.disableAckFn = func() bool { return true }

		err := handler.Handle(context.Background(), action, tacker)
		require.NoError(t, err)

		change := <-ch
		require.NoError(t, change.Ack())

		actions := tacker.Items()
		assert.Empty(t, actions)
		mockSaver.AssertExpectations(t)
	})
}

// TestClientEqual_FieldCoverage fails when a field of remote.Config,
// httpcommon.HTTPTransportSettings or tlscommon.Config is neither compared by
// clientEqual/tlsClientEqual nor listed as ignored. Ignored fields are not applied to
// the live client, so a difference in them is not a connection change. When adding a
// field, decide which list it belongs to instead of adding it to the ignored list by
// default.
func TestClientEqual_FieldCoverage(t *testing.T) {
	assertFieldsAccountedFor(t, reflect.TypeOf(remote.Config{}),
		map[string]bool{"Protocol": true, "Path": true, "Host": true, "Hosts": true, "Transport": true},
		map[string]bool{"SpaceID": true, "Headers": true},
	)

	assertFieldsAccountedFor(t, reflect.TypeOf(httpcommon.HTTPTransportSettings{}),
		map[string]bool{"TLS": true, "Proxy": true},
		map[string]bool{"Auth": true, "Timeout": true, "IdleConnTimeout": true},
	)

	assertFieldsAccountedFor(t, reflect.TypeOf(tlscommon.Config{}),
		map[string]bool{"Certificate": true, "CAs": true},
		map[string]bool{
			"Enabled":              true,
			"VerificationMode":     true,
			"Versions":             true,
			"CipherSuites":         true,
			"CurveTypes":           true,
			"Renegotiation":        true,
			"CASha256":             true,
			"CATrustedFingerprint": true,
			"CertificateReload":    true,
		},
	)
}

func assertFieldsAccountedFor(t *testing.T, typ reflect.Type, covered, ignored map[string]bool) {
	t.Helper()
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if covered[name] || ignored[name] {
			continue
		}
		t.Errorf("%s.%s is neither compared by clientEqual nor explicitly listed as ignored; "+
			"see TestClientEqual_FieldCoverage", typ.Name(), name)
	}
}

func TestPolicyChangeHandler_handlePolicyChange_FleetClientSettings(t *testing.T) {
	mockProxy := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := w.Write(nil)
			require.NoError(t, err)
		}))

	fleetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" {
			w.WriteHeader(http.StatusNotFound)
			_, err := w.Write(nil)
			require.NoError(t, err)
		}
		_, err := w.Write(nil)
		require.NoError(t, err)
	}))

	defer mockProxy.Close()
	defer fleetServer.Close()

	fleetServerURL, err := url.Parse(fleetServer.URL)
	require.NoError(t, err)

	fleetServerHost := fleetServerURL.Host
	fleetServerPort, err := strconv.Atoi(fleetServerURL.Port())
	require.NoError(t, err)

	t.Run("policy with proxy config", func(t *testing.T) {
		t.Run("fleet config unchanged when fleet client cannot be created",
			func(t *testing.T) {
				log, _ := loggertest.New("TestPolicyChangeHandler")
				var setterCalledCount int
				setter := testSetter{SetClientFn: func(c client.Sender) {
					setterCalledCount++
				}}

				originalCfg := &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Server: &configuration.FleetServerConfig{
							Host: fleetServerHost,
							Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
						},
						Client: remote.Config{
							Host:  "http://example.co",
							Hosts: []string{"http://hosts1.com", "http://hosts2.com"},
							Transport: httpcommon.HTTPTransportSettings{
								Proxy: httpcommon.HTTPClientProxySettings{
									URL: &httpcommon.ProxyURI{
										Host: "original.proxy",
									},
								}}},
					},
					Settings: configuration.DefaultSettingsConfig()}

				h := PolicyChangeHandler{
					agentInfo:             &info.AgentInfo{},
					config:                originalCfg,
					store:                 &storage.NullStore{},
					setters:               []actions.ClientSetter{&setter},
					log:                   log,
					runtimeLogLevelSetter: newMockLogLevelSetter(t),
				}

				cfg := config.MustNewConfigFrom(
					map[string]interface{}{
						"fleet.host":      "http://some.url",
						"fleet.proxy_url": "http://some.proxy",
					})

				err := h.handlePolicyChange(context.Background(), cfg, nil)
				assert.ErrorContains(t, err, "fail to create API client with updated config")

				// h.config must be unchanged since the error originated in validation, before any mutation.
				assert.Equal(t, 0, setterCalledCount)
				assert.Equal(t,
					originalCfg.Fleet.Client.Host,
					h.config.Fleet.Client.Host)
				assert.Equal(t,
					originalCfg.Fleet.Client.Hosts,
					h.config.Fleet.Client.Hosts)
				assert.Equal(t,
					originalCfg.Fleet.Client.Transport.Proxy.URL,
					h.config.Fleet.Client.Transport.Proxy.URL)
			})

		t.Run("fleet config unchanged when fleet server is unreachable",
			func(t *testing.T) {
				log, _ := loggertest.New("TestPolicyChangeHandler")
				var setterCalledCount int
				setter := testSetter{SetClientFn: func(c client.Sender) {
					setterCalledCount++
				}}

				originalCfg := &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Server: &configuration.FleetServerConfig{
							Host: fleetServerHost,
							Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
						},
						AccessAPIKey: "ignore",
						Client: remote.Config{
							Host:  "http://example.co",
							Hosts: []string{"http://hosts1.com", "http://hosts2.com"},
							Transport: httpcommon.HTTPTransportSettings{
								Proxy: httpcommon.HTTPClientProxySettings{
									URL: &httpcommon.ProxyURI{
										Host: "original.proxy",
									},
								}}},
					},
					Settings: configuration.DefaultSettingsConfig()}

				h := PolicyChangeHandler{
					agentInfo:             &info.AgentInfo{},
					config:                originalCfg,
					store:                 &storage.NullStore{},
					setters:               []actions.ClientSetter{&setter},
					log:                   log,
					runtimeLogLevelSetter: newMockLogLevelSetter(t),
				}

				cfg := config.MustNewConfigFrom(
					map[string]interface{}{
						"fleet.host":      "http://some.url",
						"fleet.proxy_url": "http://some.proxy",
					})

				err := h.handlePolicyChange(context.Background(), cfg, nil)
				assert.ErrorContains(t, err, "fail to communicate with Fleet Server API client hosts")

				// h.config must be unchanged since the error originated in validation, before any mutation.
				assert.Equal(t, 0, setterCalledCount)
				assert.Equal(t,
					originalCfg.Fleet.Client.Host,
					h.config.Fleet.Client.Host)
				assert.Equal(t,
					originalCfg.Fleet.Client.Hosts,
					h.config.Fleet.Client.Hosts)
				assert.Equal(t,
					originalCfg.Fleet.Client.Transport.Proxy.URL,
					h.config.Fleet.Client.Transport.Proxy.URL)
			})

		t.Run("a new Hosts and no proxy changes the remote config", func(t *testing.T) {
			log, _ := loggertest.New("TestPolicyChangeHandler")
			var setterCalledCount int
			setter := testSetter{SetClientFn: func(c client.Sender) {
				setterCalledCount++
			}}

			originalCfg := &configuration.Configuration{
				Fleet: &configuration.FleetAgentConfig{
					Server: &configuration.FleetServerConfig{
						Host: fleetServerHost,
						Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
					},
					AccessAPIKey: "ignore",
					Client: remote.Config{
						Host: "http://example.co",
					},
				},
				Settings: configuration.DefaultSettingsConfig()}

			h := PolicyChangeHandler{
				agentInfo:             &info.AgentInfo{},
				config:                originalCfg,
				store:                 &storage.NullStore{},
				setters:               []actions.ClientSetter{&setter},
				log:                   log,
				runtimeLogLevelSetter: defaultLogLevelSet(t),
			}

			cfg := config.MustNewConfigFrom(
				map[string]interface{}{
					"fleet.hosts": fleetServer.URL})

			err := h.handlePolicyChange(context.Background(), cfg, nil)
			require.NoError(t, err)

			assert.Equal(t, 1, setterCalledCount)
			assert.Empty(t, h.config.Fleet.Client.Host)
			assert.Empty(t, h.config.Fleet.Client.Protocol)
			assert.Empty(t, h.config.Fleet.Client.Path)
			assert.Equal(t, []string{fleetServer.URL}, h.config.Fleet.Client.Hosts)
			assert.Empty(t, h.config.Fleet.Client.Transport.Proxy.URL)
		})

		t.Run("a proxy changes the fleet client", func(t *testing.T) {
			log, _ := loggertest.New("TestPolicyChangeHandler")
			var setterCalledCount int
			setter := testSetter{SetClientFn: func(c client.Sender) {
				setterCalledCount++
			}}

			originalCfg := &configuration.Configuration{
				Fleet: &configuration.FleetAgentConfig{
					Server: &configuration.FleetServerConfig{
						Host: fleetServerHost,
						Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
					},
					AccessAPIKey: "ignore",
					Client: remote.Config{
						Transport: httpcommon.HTTPTransportSettings{
							Proxy: httpcommon.HTTPClientProxySettings{
								URL: &httpcommon.ProxyURI{
									Host: "original.proxy",
								},
							}}},
				},
				Settings: configuration.DefaultSettingsConfig()}

			h := PolicyChangeHandler{
				agentInfo:             &info.AgentInfo{},
				config:                originalCfg,
				store:                 &storage.NullStore{},
				setters:               []actions.ClientSetter{&setter},
				log:                   log,
				runtimeLogLevelSetter: defaultLogLevelSet(t),
			}

			cfg := config.MustNewConfigFrom(
				map[string]interface{}{
					"fleet.proxy_url": mockProxy.URL,
					"fleet.host":      fleetServer.URL})

			err := h.handlePolicyChange(context.Background(), cfg, nil)
			require.NoError(t, err)

			assert.Equal(t, 1, setterCalledCount)
			assert.Equal(t,
				mockProxy.URL,
				h.config.Fleet.Client.Transport.Proxy.URL.String())
		})

		t.Run("empty proxy don't change the fleet client",
			func(t *testing.T) {
				wantProxy := mockProxy.URL

				log, _ := loggertest.New("TestPolicyChangeHandler")
				var setterCalledCount int
				setter := testSetter{SetClientFn: func(c client.Sender) {
					setterCalledCount++
				}}

				mockProxyURL, err := url.Parse(mockProxy.URL)
				require.NoError(t, err)

				tmpMockProxyURI := httpcommon.ProxyURI(*mockProxyURL)
				mockProxyURI := &tmpMockProxyURI
				originalCfg := &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Server: &configuration.FleetServerConfig{
							Host: fleetServerHost,
							Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
						},
						AccessAPIKey: "ignore",
						Client: remote.Config{
							Host: fleetServerHost,
							Transport: httpcommon.HTTPTransportSettings{
								Proxy: httpcommon.HTTPClientProxySettings{
									URL: mockProxyURI,
								}}},
					},
					Settings: configuration.DefaultSettingsConfig()}

				h := PolicyChangeHandler{
					agentInfo:             &info.AgentInfo{},
					config:                originalCfg,
					store:                 &storage.NullStore{},
					setters:               []actions.ClientSetter{&setter},
					log:                   log,
					runtimeLogLevelSetter: defaultLogLevelSet(t),
				}

				cfg := config.MustNewConfigFrom(
					map[string]interface{}{
						"fleet.proxy_url": "",
						"fleet.host":      fleetServer.URL})

				err = h.handlePolicyChange(context.Background(), cfg, nil)
				require.NoError(t, err)

				assert.Equal(t, 1, setterCalledCount)
				assert.Equal(t,
					wantProxy,
					h.config.Fleet.Client.Transport.Proxy.URL.String())
			})
	})

	t.Run("Bad http status from new fleet host does not change remote config", func(t *testing.T) {
		badStatusCodes := []int{http.StatusInternalServerError, http.StatusNotFound}
		for _, httpStatusCode := range badStatusCodes {
			t.Run(fmt.Sprintf("HTTP %d", httpStatusCode), func(t *testing.T) {
				alwaysErroringServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(httpStatusCode)
					_, err := w.Write(nil)
					require.NoError(t, err)
				}))
				defer alwaysErroringServer.Close()

				log, _ := loggertest.New("TestPolicyChangeHandler")
				var setterCalledCount int
				setter := testSetter{SetClientFn: func(c client.Sender) {
					setterCalledCount++
				}}

				originalCfg := &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Server: &configuration.FleetServerConfig{
							Host: fleetServerHost,
							Port: uint16(fleetServerPort), //nolint:gosec // ignore overflow error in test
						},
						AccessAPIKey: "ignore",
						Client: remote.Config{
							Transport: httpcommon.HTTPTransportSettings{
								Proxy: httpcommon.HTTPClientProxySettings{
									URL: nil,
								}}},
					},
					Settings: configuration.DefaultSettingsConfig()}

				h := PolicyChangeHandler{
					agentInfo:             &info.AgentInfo{},
					config:                originalCfg,
					store:                 &storage.NullStore{},
					setters:               []actions.ClientSetter{&setter},
					log:                   log,
					runtimeLogLevelSetter: newMockLogLevelSetter(t),
				}

				cfg := config.MustNewConfigFrom(
					map[string]interface{}{
						"fleet.proxy_url": "",
						"fleet.hosts":     []string{alwaysErroringServer.URL},
					})

				err = h.handlePolicyChange(context.Background(), cfg, nil)
				if assert.Error(t, err, "action policy change handler should return an error if new fleet server sends back a bad status code") {
					// check that we have the correct error contents
					assert.ErrorContains(t, err, fmt.Sprintf("fleet server ping returned a bad status code: %d", httpStatusCode))
				}

				assert.Equal(t, 0, setterCalledCount, "client setter should nopt have been called as the new policy was invalid")
				assert.Equal(t, fleetServerHost, h.config.Fleet.Server.Host, "fleet server host should be unchanged since new policy has been rejected")
			})
		}
	})

	t.Run("policy with SSL config", func(t *testing.T) {
		agentChildEncPassphrase := `reallySecurePassword`
		passphrasePath := filepath.Join(t.TempDir(), "passphrase")
		err = os.WriteFile(
			passphrasePath,
			[]byte(agentChildEncPassphrase),
			0400)
		require.NoError(t, err,
			"could not write agent child certificate key passphrase to temp directory")

		fleetRootPair, fleetChildPair, err := certutil.NewRootAndChildCerts()
		require.NoError(t, err, "failed creating fleet root and child certs")

		agentRootPair, agentChildPair, err := certutil.NewRootAndChildCerts()
		require.NoError(t, err, "failed creating root and child certs")

		wrongRootPair, wrongChildPair, err := certutil.NewRootAndChildCerts()
		require.NoError(t, err, "failed creating root and child certs")

		statusHandler := func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/status" {
				w.WriteHeader(http.StatusNotFound)
				_, err := w.Write(nil)
				require.NoError(t, err)
			}
			_, err := w.Write(nil)
			require.NoError(t, err)
		}
		fleetmTLSServer := httptest.NewUnstartedServer(
			http.HandlerFunc(statusHandler))

		fleetNomTLSServer := httptest.NewUnstartedServer(
			http.HandlerFunc(statusHandler))

		fleetRootCertPool := x509.NewCertPool()
		fleetRootCertPool.AppendCertsFromPEM(fleetRootPair.Cert)
		cert, err := tls.X509KeyPair(fleetChildPair.Cert, fleetChildPair.Key)
		require.NoError(t, err, "could not create tls.Certificates from child certificate")

		agentRootCertPool := x509.NewCertPool()
		agentRootCertPool.AppendCertsFromPEM(agentRootPair.Cert)

		fleetmTLSServer.TLS = &tls.Config{
			RootCAs:      fleetRootCertPool,
			Certificates: []tls.Certificate{cert},
			ClientCAs:    agentRootCertPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}

		fleetNomTLSServer.TLS = &tls.Config{
			RootCAs:      fleetRootCertPool,
			Certificates: []tls.Certificate{cert},
		}

		fleetmTLSServer.StartTLS()
		defer fleetmTLSServer.Close()
		fleetNomTLSServer.StartTLS()
		defer fleetNomTLSServer.Close()

		trueVar := true
		caRotationWantCAs := []string{string(fleetRootPair.Cert), string(wrongRootPair.Cert)}
		tcs := []struct {
			name                     string
			originalCfg              *configuration.Configuration
			newCfg                   map[string]interface{}
			setterCalledCount        int
			wantCAs                  []string
			wantCertificateConfig    tlscommon.CertificateConfig
			assertErr                func(t *testing.T, err error)
			customLogLevelSetterMock func(t *testing.T) *mockLogLevelSetter
		}{
			{
				name: "certificate_authorities is applied when present",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetNomTLSServer.URL,
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":                 true,
					"fleet.ssl.certificate_authorities": []string{string(fleetRootPair.Cert)},
				},
				setterCalledCount: 1,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate_authorities")
				},
			},
			{
				// A CA added to the Fleet Server host, without the Fleet Server hosts
				// list changing, is applied to an already-enrolled agent's Fleet client.
				name: "certificate_authorities change is applied even when Fleet hosts are unchanged",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetNomTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{CAs: []string{string(fleetRootPair.Cert)}},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.host":                        fleetNomTLSServer.URL,
					"fleet.ssl.enabled":                 true,
					"fleet.ssl.certificate_authorities": []string{string(fleetRootPair.Cert), string(wrongRootPair.Cert)},
				},
				setterCalledCount: 1,
				wantCAs:           caRotationWantCAs,
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"a CA-only policy change must update the client's trusted CAs even when Fleet hosts are unchanged")
				},
			},
			{
				name: "certificate_authorities is ignored if empty",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							// To the reviewers: this testcase was using the mTLS fleet server in the original PR
							// https://github.com/elastic/elastic-agent/pull/4398/files#diff-09ced2f2269134a71e037d9fb1bd4a2f4a157c472f45c601b74b71ce5179d04fR491
							// but there is no way for it to work without a certificate, switched it to TLS fleet server ¯\_(ツ)_/¯
							Host: fleetNomTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{CAs: []string{string(fleetRootPair.Cert)}},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					// changing the URL for a server without TLS, so it'll
					// work without the CA.
					"fleet.host":                        fleetServer.URL,
					"fleet.ssl.enabled":                 true,
					"fleet.ssl.certificate_authorities": []string{},
				},
				setterCalledCount: 1,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate_authorities")
				},
			},
			{
				name: "certificate_authorities is ignored if absent",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetNomTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{CAs: []string{string(fleetRootPair.Cert)}},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled": true,
				},
				setterCalledCount: 1, // it should not exit early
				wantCAs:           []string{string(fleetRootPair.Cert)},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate_authorities")
				},
			},
			{
				// A policy without TLS settings and with the same Fleet host does not
				// change the connection, so the client is not replaced.
				name: "certificate_authorities is kept when the policy has none and the host is unchanged",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetNomTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{CAs: []string{string(fleetRootPair.Cert)}},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.host": fleetNomTLSServer.URL,
				},
				setterCalledCount: 0,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"a policy that does not change the connection must be applied")
				},
			},
			{
				name: "certificate_authorities isn't applied if wrong",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetNomTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									Enabled: &trueVar,
									CAs:     []string{string(fleetRootPair.Cert)}},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":                 true,
					"fleet.ssl.certificate_authorities": []string{string(wrongRootPair.Cert)},
				},
				setterCalledCount: 0,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				assertErr: func(t *testing.T, err error) {
					assert.Error(t, err,
						"bad fleet.ssl.certificate_authorities provided, it should have returned an error")
				},
				customLogLevelSetterMock: func(t *testing.T) *mockLogLevelSetter {
					// We don't expect any log level to be set if config is wrong
					return newMockLogLevelSetter(t)
				},
			},
			{
				name: "certificate and key is applied when present",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetmTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									CAs: []string{string(fleetRootPair.Cert)},
								},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":     true,
					"fleet.ssl.certificate": string(agentChildPair.Cert),
					"fleet.ssl.key":         string(agentChildPair.Key),
				},
				setterCalledCount: 1,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				wantCertificateConfig: tlscommon.CertificateConfig{
					Certificate: string(agentChildPair.Cert),
					Key:         string(agentChildPair.Key),
				},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate and key")
				},
			},
			{
				name: "certificate and key without passphrase clear out previous passphrase",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetmTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									CAs: []string{string(fleetRootPair.Cert)},
									Certificate: tlscommon.CertificateConfig{ //nolint:gosec // test fixture, not real credentials
										Certificate:    "some certificate",
										Key:            "some key",
										Passphrase:     "",
										PassphrasePath: "/path/to/passphrase",
									},
								},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":     true,
					"fleet.ssl.certificate": string(agentChildPair.Cert),
					"fleet.ssl.key":         string(agentChildPair.Key),
				},
				setterCalledCount: 1,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				wantCertificateConfig: tlscommon.CertificateConfig{
					Certificate:    string(agentChildPair.Cert),
					Key:            string(agentChildPair.Key),
					Passphrase:     "",
					PassphrasePath: "",
				},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate and key")
				},
			},
			{
				name: "certificate and key is ignored if empty",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetmTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									CAs: []string{string(fleetRootPair.Cert)},
									Certificate: tlscommon.CertificateConfig{
										Certificate: string(agentChildPair.Cert),
										Key:         string(agentChildPair.Key),
									},
								},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":     true,
					"fleet.ssl.certificate": "",
					"fleet.ssl.key":         "",
				},
				setterCalledCount: 1,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				wantCertificateConfig: tlscommon.CertificateConfig{
					Certificate: string(agentChildPair.Cert),
					Key:         string(agentChildPair.Key),
				},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate and key")
				},
			},
			{
				name: "certificate and key is ignored if absent",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetmTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									CAs: []string{string(fleetRootPair.Cert)},
									Certificate: tlscommon.CertificateConfig{
										Certificate: string(agentChildPair.Cert),
										Key:         string(agentChildPair.Key),
									},
								},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg:            map[string]interface{}{},
				setterCalledCount: 0,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				wantCertificateConfig: tlscommon.CertificateConfig{
					Certificate: string(agentChildPair.Cert),
					Key:         string(agentChildPair.Key),
				},
				assertErr: func(t *testing.T, err error) {
					assert.NoError(t, err,
						"unexpected error when applying fleet.ssl.certificate and key")
				},
			},
			{
				name: "certificate and key isn't applied if wrong",
				originalCfg: &configuration.Configuration{
					Fleet: &configuration.FleetAgentConfig{
						Client: remote.Config{
							Host: fleetmTLSServer.URL,
							Transport: httpcommon.HTTPTransportSettings{
								TLS: &tlscommon.Config{
									CAs: []string{string(fleetRootPair.Cert)},
									Certificate: tlscommon.CertificateConfig{
										Certificate: string(agentChildPair.Cert),
										Key:         string(agentChildPair.Key),
									},
								},
							},
						},
						AccessAPIKey: "ignore",
					},
					Settings: configuration.DefaultSettingsConfig(),
				},
				newCfg: map[string]interface{}{
					"fleet.ssl.enabled":     true,
					"fleet.ssl.certificate": string(wrongChildPair.Cert),
					"fleet.ssl.key":         string(wrongChildPair.Key),
				},
				setterCalledCount: 0,
				wantCAs:           []string{string(fleetRootPair.Cert)},
				wantCertificateConfig: tlscommon.CertificateConfig{
					Certificate: string(agentChildPair.Cert),
					Key:         string(agentChildPair.Key),
				},
				assertErr: func(t *testing.T, err error) {
					assert.Error(t, err,
						"wrong fleet.ssl.certificate and key should cause an error")
				},
				customLogLevelSetterMock: func(t *testing.T) *mockLogLevelSetter {
					// We don't expect any log level to be set if config is wrong
					return newMockLogLevelSetter(t)
				},
			},
		}

		for _, tc := range tcs {
			t.Run(tc.name, func(t *testing.T) {
				log, logs := loggertest.New(tc.name)
				defer func() {
					if t.Failed() {
						t.Log("test failed, see handler logs below:")
						for _, l := range logs.TakeAll() {
							t.Log(l)
						}
					}
				}()

				var setterCalledCount int
				setter := testSetter{SetClientFn: func(c client.Sender) {
					setterCalledCount++
				}}

				var logLevelSetterMock *mockLogLevelSetter
				if tc.customLogLevelSetterMock != nil {
					logLevelSetterMock = tc.customLogLevelSetterMock(t)
				} else {
					logLevelSetterMock = defaultLogLevelSet(t)
				}
				h := PolicyChangeHandler{
					agentInfo:             &info.AgentInfo{},
					config:                tc.originalCfg,
					store:                 &storage.NullStore{},
					setters:               []actions.ClientSetter{&setter},
					log:                   log,
					runtimeLogLevelSetter: logLevelSetterMock,
				}

				cfg := config.MustNewConfigFrom(tc.newCfg)

				err := h.handlePolicyChange(context.Background(), cfg, nil)
				tc.assertErr(t, err)

				assert.Equal(t, tc.setterCalledCount, setterCalledCount,
					"setter was not called")
				if assert.NotNil(t, h.config.Fleet.Client.Transport.TLS, "TLS settings in fleet client config should not be null") {
					// The order of the CAs is not meaningful.
					assert.ElementsMatch(t,
						tc.wantCAs, h.config.Fleet.Client.Transport.TLS.CAs,
						"unexpected CAs")
					assert.Equal(t,
						tc.wantCertificateConfig, h.config.Fleet.Client.Transport.TLS.Certificate,
						"unexpected certificate/key pair")
				}
			})
		}
	})
}

func TestTLSClientEqual(t *testing.T) {
	cert := tlscommon.CertificateConfig{Certificate: "cert", Key: "key"}
	otherCert := tlscommon.CertificateConfig{Certificate: "other cert", Key: "other key"}

	tcs := []struct {
		name    string
		current *tlscommon.Config
		policy  *tlscommon.Config
		want    bool
	}{
		{name: "both nil", want: true},
		{
			name:    "policy without TLS keeps the local CAs and certificate",
			current: &tlscommon.Config{CAs: []string{"ca"}, Certificate: cert},
			want:    true,
		},
		{
			name:    "policy with empty CAs and certificate keeps the local ones",
			current: &tlscommon.Config{CAs: []string{"ca"}, Certificate: cert},
			policy:  &tlscommon.Config{},
			want:    true,
		},
		{
			name:    "policy repeats the local CAs and certificate",
			current: &tlscommon.Config{CAs: []string{"ca"}, Certificate: cert},
			policy:  &tlscommon.Config{CAs: []string{"ca"}, Certificate: cert},
			want:    true,
		},
		{
			name:    "policy repeats the local certificate and has no CAs",
			current: &tlscommon.Config{CAs: []string{"ca"}, Certificate: cert},
			policy:  &tlscommon.Config{Certificate: cert},
			want:    true,
		},
		{
			name:    "same CAs in another order",
			current: &tlscommon.Config{CAs: []string{"ca1", "ca2"}},
			policy:  &tlscommon.Config{CAs: []string{"ca2", "ca1"}},
			want:    true,
		},
		{
			name:   "empty policy TLS block is applied once to an agent without TLS settings",
			policy: &tlscommon.Config{},
			want:   false,
		},
		{
			name:   "policy adds CAs to an agent without TLS settings",
			policy: &tlscommon.Config{CAs: []string{"ca"}},
			want:   false,
		},
		{
			name:    "policy rotates the CA",
			current: &tlscommon.Config{CAs: []string{"ca"}},
			policy:  &tlscommon.Config{CAs: []string{"new ca"}},
			want:    false,
		},
		{
			name:    "policy adds a CA",
			current: &tlscommon.Config{CAs: []string{"ca"}},
			policy:  &tlscommon.Config{CAs: []string{"ca", "new ca"}},
			want:    false,
		},
		{
			name:    "policy changes the certificate",
			current: &tlscommon.Config{Certificate: cert},
			policy:  &tlscommon.Config{Certificate: otherCert},
			want:    false,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tlsClientEqual(tc.current, tc.policy))
		})
	}
}

type testAcker struct {
	acked     []string
	ackedLock sync.Mutex
}

func (t *testAcker) Ack(_ context.Context, action fleetapi.Action) error {
	t.ackedLock.Lock()
	defer t.ackedLock.Unlock()

	if t.acked == nil {
		t.acked = make([]string, 0)
	}

	t.acked = append(t.acked, action.ID())
	return nil
}

func (t *testAcker) Commit(_ context.Context) error {
	return nil
}

func (t *testAcker) Clear() {
	t.ackedLock.Lock()
	defer t.ackedLock.Unlock()

	t.acked = make([]string, 0)
}

func (t *testAcker) Items() []string {
	t.ackedLock.Lock()
	defer t.ackedLock.Unlock()
	return t.acked
}

type testSetter struct {
	SetClientFn func(c client.Sender)
}

func (s *testSetter) SetClient(c client.Sender) {
	s.SetClientFn(c)
}

func TestPolicyChangeHandler_handlePolicyChange_LogLevelSet(t *testing.T) {

	matchLogLevel := func(expectedLevel logger.Level) func(*logger.Level) bool {
		return func(level *logger.Level) bool {
			if level == nil {
				return false
			}
			return expectedLevel == *level
		}
	}

	type args struct {
		c map[string]any
	}
	tests := []struct {
		name              string
		args              args
		setupExpectations func(setter *mockLogLevelSetter)
		wantErr           assert.ErrorAssertionFunc
	}{
		{
			name: "set debug log level from policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "debug",
				},
			},
			setupExpectations: func(setter *mockLogLevelSetter) {
				setter.EXPECT().SetLogLevel(mock.Anything, mock.MatchedBy(matchLogLevel(logp.DebugLevel))).Return(nil).Once()
			},
			wantErr: assert.NoError,
		},
		{
			name: "set info log level from policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "info",
				},
			},
			setupExpectations: func(setter *mockLogLevelSetter) {
				setter.EXPECT().
					SetLogLevel(mock.Anything, mock.MatchedBy(matchLogLevel(logp.InfoLevel))).
					Return(nil).Once()
			},
			wantErr: assert.NoError,
		},
		{
			name: "set warning log level from policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "warning",
				},
			},
			setupExpectations: func(setter *mockLogLevelSetter) {
				setter.EXPECT().
					SetLogLevel(mock.Anything, mock.MatchedBy(matchLogLevel(logp.WarnLevel))).
					Return(nil).Once()
			},
			wantErr: assert.NoError,
		},
		{
			name: "set error log level from policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "error",
				},
			},
			setupExpectations: func(setter *mockLogLevelSetter) {
				setter.EXPECT().
					SetLogLevel(mock.Anything, mock.MatchedBy(matchLogLevel(logp.ErrorLevel))).
					Return(nil).Once()
			},
			wantErr: assert.NoError,
		},
		{
			name: "set critical log level from policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "critical",
				},
			},
			setupExpectations: func(setter *mockLogLevelSetter) {
				setter.EXPECT().
					SetLogLevel(mock.Anything, mock.MatchedBy(matchLogLevel(logp.CriticalLevel))).
					Return(nil).Once()
			},
			wantErr: assert.NoError,
		},
		{
			name: "Error: Wrong log level error in policy",
			args: args{
				c: map[string]interface{}{
					"agent.logging.level": "asdasd",
				},
			},
			// don't set any expectations on the LogLevelSetter mock because we don't expect any calls
			setupExpectations: nil,
			wantErr:           assert.Error,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			log, _ := loggertest.New(tt.name)
			mockLogSetter := newMockLogLevelSetter(t)

			if tt.setupExpectations != nil {
				tt.setupExpectations(mockLogSetter)
			}

			h := &PolicyChangeHandler{
				log:                   log,
				agentInfo:             &info.AgentInfo{},
				config:                configuration.DefaultConfiguration(),
				store:                 &storage.NullStore{},
				runtimeLogLevelSetter: mockLogSetter,
			}

			tt.wantErr(t, h.handlePolicyChange(context.Background(), config.MustNewConfigFrom(tt.args.c), nil), fmt.Sprintf("handlePolicyChange(ctx, %v)", tt.args.c))
		})
	}
}

func TestPolicyChangeHandler_handlePolicyChange_LogLevelPersistedToConfig(t *testing.T) {
	tests := []struct {
		name                 string
		policyLevel          string
		overrideLevel        string
		expectedRuntimeLevel logp.Level
	}{
		{
			name:                 "error level is persisted to h.config",
			policyLevel:          "error",
			expectedRuntimeLevel: logp.ErrorLevel,
		},
		{
			name:                 "debug level is persisted to h.config",
			policyLevel:          "debug",
			expectedRuntimeLevel: logp.DebugLevel,
		},
		{
			name:                 "warning level is persisted to h.config",
			policyLevel:          "warning",
			expectedRuntimeLevel: logp.WarnLevel,
		},
		{
			name:                 "per-agent override survives policy change and is persisted",
			policyLevel:          "info",
			overrideLevel:        "warning",
			expectedRuntimeLevel: logp.WarnLevel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log, _ := loggertest.New(tt.name)

			runtime := tt.expectedRuntimeLevel
			mockLogSetter := newMockLogLevelSetter(t)
			mockLogSetter.EXPECT().SetLogLevel(mock.Anything, &runtime).Return(nil).Once()

			mockAgent := info.NewMockAgent(t)
			mockAgent.EXPECT().SetLogLevelPolicy(tt.policyLevel).Return().Once()
			mockAgent.EXPECT().GetLogLevelRuntime().Return(runtime.String()).Once()
			mockAgent.EXPECT().AgentID().Return("agent-id").Once()
			mockAgent.EXPECT().Headers().Return(nil).Once()
			mockAgent.EXPECT().GetLogLevelOverride().Return(tt.overrideLevel).Once()

			capture := &captureStore{}
			h := &PolicyChangeHandler{
				log:                   log,
				agentInfo:             mockAgent,
				config:                configuration.DefaultConfiguration(),
				store:                 capture,
				runtimeLogLevelSetter: mockLogSetter,
			}

			cfg := config.MustNewConfigFrom(map[string]interface{}{
				"agent.logging.level": tt.policyLevel,
			})
			err := h.handlePolicyChange(context.Background(), cfg, nil)
			require.NoError(t, err)

			var policyLvl logp.Level
			require.NoError(t, policyLvl.Unpack(tt.policyLevel))
			assert.Equal(t, policyLvl, h.config.Settings.LoggingConfig.Level,
				"h.config.Settings.LoggingConfig.Level should be updated to the policy log level")

			require.NotEmpty(t, capture.saved, "saveConfig should have written to the store")
			var got map[string]any
			require.NoError(t, yaml.Unmarshal(capture.saved, &got))
			agentSection, ok := got["agent"].(map[string]any)
			require.True(t, ok, "saved yaml must contain agent section")
			assert.Equal(t, tt.policyLevel, agentSection["logging.level"], "agent.logging.level should be persisted to fleet.enc")

			override, present := agentSection["logging.level_override"]
			if tt.overrideLevel != "" {
				assert.True(t, present, "agent.logging.level_override should be persisted when AgentInfo holds an override")
				assert.Equal(t, tt.overrideLevel, override)
			} else {
				assert.False(t, present, "agent.logging.level_override should not be persisted when AgentInfo holds no override")
			}
		})
	}
}

func TestPolicyChangeHandler_handlePolicyChange_TagsAreAppliedAndPersisted(t *testing.T) {
	log, _ := loggertest.New(t.Name())

	mockLogSetter := newMockLogLevelSetter(t)
	mockLogSetter.EXPECT().SetLogLevel(mock.Anything, mock.Anything).Return(nil).Once()

	mockAgent := info.NewMockAgent(t)
	mockAgent.EXPECT().SetLogLevelPolicy(mock.Anything).Return().Once()
	mockAgent.EXPECT().GetLogLevelRuntime().Return("info").Once()
	mockAgent.EXPECT().AgentID().Return("agent-id").Once()
	mockAgent.EXPECT().Headers().Return(nil).Once()
	mockAgent.EXPECT().GetLogLevelOverride().Return("").Once()

	capture := &captureStore{}
	h := &PolicyChangeHandler{
		log:                   log,
		agentInfo:             mockAgent,
		config:                configuration.DefaultConfiguration(),
		store:                 capture,
		runtimeLogLevelSetter: mockLogSetter,
	}

	cfg := config.MustNewConfigFrom(map[string]interface{}{
		// tag1 should be deduplicated since it appears twice and has leading/trailing spaces.
		"agent.tags": []string{"tag1", "tag2", " tag1 "},
		"agent.features.include_tags_in_events.enabled": true,
	})
	err := h.handlePolicyChange(t.Context(), cfg, nil)
	require.NoError(t, err)

	require.NotEmpty(t, capture.saved, "saveConfig should have written to the store")
	var got map[string]any
	require.NoError(t, yaml.Unmarshal(capture.saved, &got))
	agentSection, ok := got["agent"].(map[string]any)
	require.True(t, ok, "saved yaml must contain agent section")

	tags, ok := agentSection["tags"].([]interface{})
	require.True(t, ok, "agent.tags should be persisted to fleet.enc")
	require.Len(t, tags, 2)
	assert.Equal(t, "tag1", tags[0])
	assert.Equal(t, "tag2", tags[1])

	c, err := cfg.ToMapStr()
	require.NoError(t, err)
	flags, err := features.Parse(c)
	require.NoError(t, err)
	assert.True(t, flags.IncludeTagsInEvents(), "feature flag include_tags_in_events should be enabled")
}

func TestPolicyChangeHandler_handlePolicyChange_MonitoringHTTPHostPreserved(t *testing.T) {
	// Regression test for https://github.com/elastic/elastic-agent/issues/4582-style breakage:
	// a locally-configured agent.monitoring.http.host (e.g. 0.0.0.0 for Kubernetes probes) must
	// survive a Fleet policy check-in, since Fleet policies never carry a monitoring.http section.
	t.Run("policy without a monitoring.http section leaves the local host binding untouched", func(t *testing.T) {
		log, _ := loggertest.New(t.Name())

		cfg := configuration.DefaultConfiguration()
		cfg.Settings.MonitoringConfig.HTTP.Host = "0.0.0.0"
		cfg.Settings.MonitoringConfig.HTTP.Port = 6791

		h := &PolicyChangeHandler{
			log:                   log,
			agentInfo:             &info.AgentInfo{},
			config:                cfg,
			store:                 &storage.NullStore{},
			runtimeLogLevelSetter: defaultLogLevelSet(t),
		}

		// A typical Fleet policy: no "agent.monitoring.http" key at all.
		policy := config.MustNewConfigFrom(map[string]interface{}{
			"agent.monitoring.enabled": true,
			"agent.monitoring.logs":    true,
			"agent.monitoring.metrics": true,
		})

		err := h.handlePolicyChange(context.Background(), policy, nil)
		require.NoError(t, err)

		assert.Equal(t, "0.0.0.0", h.config.Settings.MonitoringConfig.HTTP.Host,
			"local monitoring.http.host must not be reset to the library default on policy check-in")
		assert.Equal(t, 6791, h.config.Settings.MonitoringConfig.HTTP.Port)
	})

	t.Run("policy that explicitly sets monitoring.http.host overrides the local value", func(t *testing.T) {
		log, _ := loggertest.New(t.Name())

		cfg := configuration.DefaultConfiguration()
		cfg.Settings.MonitoringConfig.HTTP.Host = "0.0.0.0"

		h := &PolicyChangeHandler{
			log:                   log,
			agentInfo:             &info.AgentInfo{},
			config:                cfg,
			store:                 &storage.NullStore{},
			runtimeLogLevelSetter: defaultLogLevelSet(t),
		}

		policy := config.MustNewConfigFrom(map[string]interface{}{
			"agent.monitoring.http.host": "192.168.1.1",
		})

		err := h.handlePolicyChange(context.Background(), policy, nil)
		require.NoError(t, err)

		assert.Equal(t, "192.168.1.1", h.config.Settings.MonitoringConfig.HTTP.Host,
			"an explicit policy value should still take precedence over the local config")
	})

	t.Run("host set via elastic-agent.yml survives repeated policy check-ins", func(t *testing.T) {
		log, _ := loggertest.New(t.Name())

		cfg := configuration.DefaultConfiguration()
		cfg.Settings.MonitoringConfig.HTTP.Host = "0.0.0.0"

		defaultLogLevel := logger.DefaultLogLevel
		logLevelSetter := newMockLogLevelSetter(t)
		logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &defaultLogLevel).Return(nil)

		h := &PolicyChangeHandler{
			log:                   log,
			agentInfo:             &info.AgentInfo{},
			config:                cfg,
			store:                 &storage.NullStore{},
			runtimeLogLevelSetter: logLevelSetter,
		}

		policy := config.MustNewConfigFrom(map[string]interface{}{
			"agent.monitoring.enabled": true,
		})

		for i := 0; i < 3; i++ {
			err := h.handlePolicyChange(context.Background(), policy, nil)
			require.NoError(t, err)
			require.Equal(t, "0.0.0.0", h.config.Settings.MonitoringConfig.HTTP.Host,
				"host binding must survive every subsequent policy check-in, not just the first")
		}
	})
}

// captureStore is a storage.Store that records the bytes passed to Save so a
// test can assert on the yaml that fleetToReader produced.
type captureStore struct {
	saved []byte
}

func (c *captureStore) Save(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	c.saved = b
	return nil
}

func TestPolicyChangeHandler_handlePolicyChange_LoggingOutputChanges(t *testing.T) {
	tests := []struct {
		name string
		// fallback is the value used when Fleet does not set the field.
		fallback map[string]interface{}
		// current is the value the agent is using before the policy change.
		current map[string]interface{}
		// policy is the value sent by Fleet.
		policy map[string]interface{}
		// want is the value expected after applying the policy.
		want map[string]interface{}
		// wantReExec says whether the change requires an agent restart.
		wantReExec bool
		// replay runs the same policy again using the persisted configuration.
		replay bool
	}{
		{
			name: "level-only policy preserves fallback to_files",
			fallback: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			policy: map[string]interface{}{
				"agent.logging.level": "debug",
			},
			want: map[string]interface{}{
				"agent.logging.level": "debug",
			},
			wantReExec: false,
		},
		{
			name: "changing agent to_files triggers re-exec",
			fallback: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			policy: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			want: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			wantReExec: true,
		},
		{
			name: "explicit agent to_files=false triggers re-exec",
			fallback: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			policy: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			want: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			wantReExec: true,
		},
		{
			name: "changing agent files.path triggers re-exec",
			fallback: map[string]interface{}{
				"agent.logging.files.path": "/baseline",
			},
			current: map[string]interface{}{
				"agent.logging.files.path": "/baseline",
			},
			policy: map[string]interface{}{
				"agent.logging.files.path": "/fleet",
			},
			want: map[string]interface{}{
				"agent.logging.files.path": "/fleet",
			},
			wantReExec: true,
		},
		{
			name: "replaying agent to_files policy does not re-exec",
			fallback: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			policy: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			want: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			wantReExec: false,
			replay:     true,
		},
		{
			name: "removing agent to_files restores fallback value",
			fallback: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.to_files": true,
			},
			policy: map[string]interface{}{}, // empty policy
			want: map[string]interface{}{
				"agent.logging.to_files": false,
			},
			wantReExec: true,
		},
		{
			name: "changing event_data.to_files triggers re-exec",
			fallback: map[string]interface{}{
				"agent.logging.event_data.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.event_data.to_files": false,
			},
			policy: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			want: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			wantReExec: true,
		},
		{
			name: "replaying event_data.to_files policy does not re-exec",
			fallback: map[string]interface{}{
				"agent.logging.event_data.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			policy: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			want: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			wantReExec: false,
			replay:     true,
		},
		{
			name: "removing event_data.to_files restores fallback value",
			fallback: map[string]interface{}{
				"agent.logging.event_data.to_files": false,
			},
			current: map[string]interface{}{
				"agent.logging.event_data.to_files": true,
			},
			policy: map[string]interface{}{},
			want: map[string]interface{}{
				"agent.logging.event_data.to_files": false,
			},
			wantReExec: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			log, _ := loggertest.New(t.Name())
			fallbackConfig, err := configuration.NewFromConfig(config.MustNewConfigFrom(test.fallback))
			require.NoError(t, err)

			currentConfig, err := configuration.NewFromConfig(config.MustNewConfigFrom(test.current))
			require.NoError(t, err)

			wantLevel := logp.InfoLevel
			if level, ok := test.policy["agent.logging.level"].(string); ok {
				require.NoError(t, wantLevel.Unpack(level))
			}

			runPolicyChange := func(currentConfig *configuration.Configuration, wantReExec bool) *configuration.Configuration {
				t.Helper()

				logLevelSetter := newMockLogLevelSetter(t)
				logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &wantLevel).Return(nil).Once()
				if wantReExec {
					logLevelSetter.EXPECT().ReExec(mock.Anything).Return().Once()
				}

				store := &captureStore{}
				h := &PolicyChangeHandler{
					log:                   log,
					agentInfo:             &info.AgentInfo{},
					config:                currentConfig,
					fallbackConfig:        fallbackConfig,
					store:                 store,
					runtimeLogLevelSetter: logLevelSetter,
				}

				err := h.handlePolicyChange(t.Context(), config.MustNewConfigFrom(test.policy), nil)
				require.NoError(t, err)
				if wantReExec {
					logLevelSetter.AssertNumberOfCalls(t, "ReExec", 1)
				} else {
					logLevelSetter.AssertNotCalled(t, "ReExec", mock.Anything)
				}
				assertLoggingOutputsEqual(t, h.config, test.want)

				persistedRaw, err := config.NewConfigFrom(store.saved)
				require.NoError(t, err)
				persisted, err := configuration.NewFromConfig(persistedRaw)
				require.NoError(t, err)
				assertLoggingOutputsEqual(t, persisted, test.want)
				return persisted
			}

			runs := 1
			if test.replay {
				runs = 2
			}
			for run := 0; run < runs; run++ {
				wantReExec := test.wantReExec && run == 0
				currentConfig = runPolicyChange(currentConfig, wantReExec)
			}
		})
	}
}

func assertLoggingOutputsEqual(t *testing.T, cfg *configuration.Configuration, want map[string]interface{}) {
	t.Helper()
	got := map[string]interface{}{
		"agent.logging.level":                cfg.Settings.LoggingConfig.Level.String(),
		"agent.logging.to_files":             cfg.Settings.LoggingConfig.ToFiles,
		"agent.logging.to_stderr":            cfg.Settings.LoggingConfig.ToStderr,
		"agent.logging.event_data.to_files":  cfg.Settings.EventLoggingConfig.ToFiles,
		"agent.logging.event_data.to_stderr": cfg.Settings.EventLoggingConfig.ToStderr,
		"agent.logging.files.path":           cfg.Settings.LoggingConfig.Files.Path,
	}
	for field, expected := range want {
		assert.Equal(t, expected, got[field], field)
	}
}

func TestFleetToReaderPersistsLoggingOutputFlags(t *testing.T) {
	agentInfo := &info.AgentInfo{}

	t.Run("to_stderr=true is round-tripped through save/load", func(t *testing.T) {
		cfg := configuration.DefaultConfiguration()
		cfg.Settings.LoggingConfig.ToStderr = true
		cfg.Settings.LoggingConfig.ToFiles = false

		reader, err := fleetToReader(agentInfo.AgentID(), agentInfo.Headers(), "", cfg)
		require.NoError(t, err)

		reloaded, err := config.NewConfigFrom(reader)
		require.NoError(t, err)

		reloadedFull, err := configuration.NewFromConfig(reloaded)
		require.NoError(t, err)

		assert.Equal(t, cfg.Settings.LoggingConfig.ToStderr, reloadedFull.Settings.LoggingConfig.ToStderr,
			"LoggingConfig.ToStderr must survive the save/load cycle to prevent a re-exec loop")
		assert.Equal(t, cfg.Settings.LoggingConfig.ToFiles, reloadedFull.Settings.LoggingConfig.ToFiles,
			"LoggingConfig.ToFiles must survive the save/load cycle to prevent a re-exec loop")
	})

	t.Run("hasLoggingConfigChanged returns false after save/load with same policy", func(t *testing.T) {
		cfg := configuration.DefaultConfiguration()
		cfg.Settings.LoggingConfig.ToStderr = true
		cfg.Settings.LoggingConfig.ToFiles = false

		reader, err := fleetToReader(agentInfo.AgentID(), agentInfo.Headers(), "", cfg)
		require.NoError(t, err)

		reloaded, err := config.NewConfigFrom(reader)
		require.NoError(t, err)

		reloadedFull, err := configuration.NewFromConfig(reloaded)
		require.NoError(t, err)

		h := &PolicyChangeHandler{config: reloadedFull}

		policyWithSameLogging, err := configuration.NewFromConfig(config.MustNewConfigFrom(map[string]interface{}{
			"agent.logging.to_stderr": true,
			"agent.logging.to_files":  false,
		}))
		require.NoError(t, err)

		loggingConfig := &logger.Config{ToStderr: true, ToFiles: false}
		_, needsReExec := h.buildConfigPatch(policyWithSameLogging, nil, nil, loggingConfig)
		assert.False(t, needsReExec,
			"after re-exec + reload the same policy must not be detected as a logging change, which would cause an infinite re-exec loop")
	})
}

func defaultLogLevelSet(t *testing.T) *mockLogLevelSetter {
	defaultLogLevel := logger.DefaultLogLevel
	logLevelSetter := newMockLogLevelSetter(t)
	logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &defaultLogLevel).Return(nil).Once()
	return logLevelSetter
}

// configPatchFrom reads a configPatch-shaped snapshot from a full configuration.
// It is the reverse of configWithPatch and commitConfig, used to verify that
// those functions cover every field in configPatch.
func configPatchFrom(cfg *configuration.Configuration) configPatch {
	return configPatch{
		eventLogging:    *cfg.Settings.EventLoggingConfig,
		logging:         *cfg.Settings.LoggingConfig,
		fleetClient:     cfg.Fleet.Client,
		monitoringHTTP:  cfg.Settings.MonitoringConfig.HTTP,
		monitoringPprof: cfg.Settings.MonitoringConfig.Pprof,
		tags:            cfg.Settings.Tags,
	}
}

// mockStateStore implements the package-local stateStore interface to spy on
// SetAction/Save calls from the policy-change handler.
type mockStateStore struct {
	mock.Mock
}

func (m *mockStateStore) SetAction(a fleetapi.Action) {
	m.Called(a)
}

func (m *mockStateStore) Save() error {
	args := m.Called()
	return args.Error(0)
}

func (m *mockStateStore) AckToken() string {
	args := m.Called()
	return args.String(0)
}

func (m *mockStateStore) SetAckToken(s string) {
	m.Called(s)
}

func (m *mockStateStore) Action() fleetapi.Action {
	args := m.Called()
	a, _ := args.Get(0).(fleetapi.Action)
	return a
}

func (m *mockStateStore) SaveAction(a fleetapi.Action) error {
	args := m.Called(a)
	return args.Error(0)
}

func (m *mockStateStore) SetUninstallContext(signatureValidationKey []byte, eligible bool) {
	m.Called(signatureValidationKey, eligible)
}

func newStateStoreMock() *mockStateStore {
	s := &mockStateStore{}
	s.On("SaveAction", mock.Anything).Return(nil).Once()
	return s
}

// errorStore is a storage.Store that always returns an error from Save.
type errorStore struct{ err error }

func (e *errorStore) Save(_ io.Reader) error { return e.err }

func TestPolicyChangeStateStoreSaveFail(t *testing.T) {
	log, _ := logger.New("", false)
	agentInfo := &info.AgentInfo{}

	ch := make(chan coordinator.ConfigChange, 1)
	tacker := &testAcker{}

	// Policy sets a non-default log level so the non-mutation assertion below
	// is meaningful: if commitConfig ran, h.config.Settings.LoggingConfig.Level
	// would change from the default to debug.
	action := &fleetapi.ActionPolicyChange{
		ActionID:   "abc123",
		ActionType: "POLICY_CHANGE",
		Data:       fleetapi.ActionPolicyChangeData{Policy: map[string]interface{}{"agent.logging.level": "debug"}},
	}

	failStore := &mockStateStore{}
	failStore.On("SaveAction", action).Return(errors.New("injected disk error")).Once()

	debugLevel := logp.DebugLevel
	logLevelSetter := newMockLogLevelSetter(t)
	logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &debugLevel).Return(nil).Once()

	cfg := configuration.DefaultConfiguration()
	handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, &storage.NullStore{}, failStore, ch, logLevelSetter)
	original := configPatchFrom(handler.config)

	err := handler.Handle(context.Background(), action, tacker)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to persist policy action to state store")
	assert.Empty(t, ch, "policyChange must not be queued when state store write fails")
	assert.Empty(t, tacker.Items(), "Fleet must not be ACKed when state store write fails")
	assert.Equal(t, original, configPatchFrom(handler.config), "h.config must be unchanged when state store write fails")
	failStore.AssertExpectations(t)
}

func TestPolicyChangeSaveConfigFail(t *testing.T) {
	log, _ := logger.New("", false)
	agentInfo := &info.AgentInfo{}

	ch := make(chan coordinator.ConfigChange, 1)
	tacker := &testAcker{}

	// Policy sets a non-default log level so the non-mutation assertion below
	// is meaningful: if commitConfig ran, h.config.Settings.LoggingConfig.Level
	// would change from the default to debug.
	action := &fleetapi.ActionPolicyChange{
		ActionID:   "def456",
		ActionType: "POLICY_CHANGE",
		Data:       fleetapi.ActionPolicyChangeData{Policy: map[string]interface{}{"agent.logging.level": "debug"}},
	}

	// saveConfig is written before stateStore, so when saveConfig fails the
	// stateStore is never touched — no SaveAction calls expected.
	untouchedStore := &mockStateStore{}
	failFleetStore := &errorStore{err: errors.New("injected fleet.enc write error")}

	debugLevel := logp.DebugLevel
	logLevelSetter := newMockLogLevelSetter(t)
	logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &debugLevel).Return(nil).Once()

	cfg := configuration.DefaultConfiguration()
	handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, failFleetStore, untouchedStore, ch, logLevelSetter)
	original := configPatchFrom(handler.config)

	err := handler.Handle(context.Background(), action, tacker)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to persist policy config")
	assert.Empty(t, ch, "policyChange must not be queued when fleet.enc write fails")
	assert.Empty(t, tacker.Items(), "Fleet must not be ACKed when fleet.enc write fails")
	assert.Equal(t, original, configPatchFrom(handler.config), "h.config must be unchanged when fleet.enc write fails")
	untouchedStore.AssertExpectations(t)
}

func TestConfigPatchCompleteness(t *testing.T) {
	// Field count guard: update this number when adding fields to configPatch,
	// and update configPatchFrom, configWithPatch, and commitConfig to match.
	assert.Equal(t, 6, reflect.TypeOf(configPatch{}).NumField(),
		"configPatch has new fields — update configPatchFrom, configWithPatch, and commitConfig")

	cfg := configuration.DefaultConfiguration()
	h := &PolicyChangeHandler{config: cfg}

	// Use values that differ from the defaults so the round-trip and non-mutation
	// assertions below are meaningful (equal values would pass even with bugs).
	altHTTP := &monitoringCfg.MonitoringHTTPConfig{Host: "1.2.3.4", Port: 1234}
	altPprof := &monitoringCfg.PprofConfig{Enabled: true}
	patch := configPatch{
		eventLogging:    logger.Config{ToStderr: true, ToFiles: false},
		logging:         logger.Config{ToStderr: false, ToFiles: true},
		fleetClient:     remote.Config{Host: "https://fleet.example.com"},
		monitoringHTTP:  altHTTP,
		monitoringPprof: altPprof,
		tags:            []string{"tag1", "tag2"},
	}
	// configWithPatch: every patch field must appear in the returned config.
	// Non-mutation of h.config is verified by TestConfigWithPatchDoesNotMutateConfig.
	got := h.configWithPatch(patch)
	assert.Equal(t, patch, configPatchFrom(got),
		"configWithPatch must copy all configPatch fields into the returned configuration")

	// commitConfig round-trip: every field in patch must be written to h.config.
	h.commitConfig(patch)
	assert.Equal(t, patch, configPatchFrom(h.config),
		"commitConfig must write all configPatch fields into h.config")
}

func TestConfigWithPatchDoesNotMutateConfig(t *testing.T) {
	// Serialize h.config before and after calling configWithPatch with a patch
	// that differs in every field. Any shared-pointer aliasing that lets the
	// patch write through to h.config will produce a different YAML output.
	// This catches mutations at any nesting depth, not just the five fields
	// tracked by configPatch.
	cfg := configuration.DefaultConfiguration()
	cfg.Fleet.Client.Host = "http://original.fleet.example.com"
	cfg.Settings.MonitoringConfig.HTTP.Host = "0.0.0.0"

	h := &PolicyChangeHandler{config: cfg}

	before, err := yaml.Marshal(cfg)
	require.NoError(t, err)

	patch := configPatch{
		eventLogging:    logger.Config{ToStderr: true},
		logging:         logger.Config{ToFiles: true},
		fleetClient:     remote.Config{Host: "http://new.fleet.example.com"},
		monitoringHTTP:  &monitoringCfg.MonitoringHTTPConfig{Host: "1.2.3.4", Port: 1234},
		monitoringPprof: &monitoringCfg.PprofConfig{Enabled: true},
	}
	h.configWithPatch(patch)

	after, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after),
		"configWithPatch must not mutate h.config — check for shallow-copy pointer aliasing")
}

func TestPolicyChangeNilStateStore(t *testing.T) {
	log, _ := logger.New("", false)
	agentInfo := &info.AgentInfo{}

	ch := make(chan coordinator.ConfigChange, 1)
	action := &fleetapi.ActionPolicyChange{
		ActionID:   "nil-store",
		ActionType: "POLICY_CHANGE",
		Data:       fleetapi.ActionPolicyChangeData{Policy: map[string]interface{}{"k": "v"}},
	}
	cfg := configuration.DefaultConfiguration()
	handler := NewPolicyChangeHandler(log, agentInfo, nil, cfg, &storage.NullStore{}, nil, ch, defaultLogLevelSet(t))
	require.NoError(t, handler.Handle(context.Background(), action, noopacker.New()))
	assert.Len(t, ch, 1, "policyChange must be queued when stateStore is nil")
}

// TestPolicyChangeValidLimitsAccepted makes sure that valid limits values do not cause the policy to be rejected.
func TestPolicyChangeValidLimitsAccepted(t *testing.T) {
	tests := []struct {
		name   string
		policy map[string]interface{}
	}{
		{
			name: "cpu and go_max_procs are set",
			policy: map[string]interface{}{
				"agent.limits.collection.cpu": 50,
				"agent.limits.go_max_procs":   2,
			},
		},
		{
			name:   "cpu has no value, which disables the limit",
			policy: map[string]interface{}{"agent.limits.collection.cpu": nil},
		},
		{
			// Fleet sends a policy as JSON, so a number reaches the Agent as a float.
			name:   "cpu is a JSON number",
			policy: map[string]interface{}{"agent.limits.collection.cpu": float64(50)},
		},
		{
			name:   "cpu is 1",
			policy: map[string]interface{}{"agent.limits.collection.cpu": 1},
		},
		{
			name:   "cpu is 100",
			policy: map[string]interface{}{"agent.limits.collection.cpu": 100},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log, _ := loggertest.New(tt.name)

			ch := make(chan coordinator.ConfigChange, 1)
			action := &fleetapi.ActionPolicyChange{
				ActionID:   "valid-limits",
				ActionType: "POLICY_CHANGE",
				Data:       fleetapi.ActionPolicyChangeData{Policy: tt.policy},
			}
			stateStore := newStateStoreMock()
			capture := &captureStore{}
			handler := NewPolicyChangeHandler(log, &info.AgentInfo{}, nil, configuration.DefaultConfiguration(), capture, stateStore, ch, defaultLogLevelSet(t))

			require.NoError(t, handler.Handle(context.Background(), action, noopacker.New()))
			assert.Len(t, ch, 1, "policyChange must be queued")
			assert.NotEmpty(t, capture.saved, "fleet.enc must be written")
			stateStore.AssertExpectations(t)
		})
	}
}

func TestPolicyChangeInvalidLimitsRejectedBeforePersisting(t *testing.T) {
	const limitsErr = "failed to validate limits config"
	const cpuErr = "agent.limits.collection.cpu"
	const cpuRule = "must be a whole number from 1 to 100"
	const fleetClientErr = "failed to validate Fleet client config"

	tests := []struct {
		name         string
		policy       map[string]interface{}
		setters      []actions.ClientSetter
		wantErrParts []string
	}{
		{
			name:         "cpu is 0",
			policy:       map[string]interface{}{"agent.limits.collection.cpu": 0},
			wantErrParts: []string{limitsErr, cpuErr, cpuRule},
		},
		{
			name:         "cpu is above 100",
			policy:       map[string]interface{}{"agent.limits.collection.cpu": 101},
			wantErrParts: []string{limitsErr, cpuErr, cpuRule},
		},
		{
			name:         "cpu is not a number",
			policy:       map[string]interface{}{"agent.limits.collection.cpu": "abc"},
			wantErrParts: []string{limitsErr, cpuErr, cpuRule},
		},
		{
			name:         "cpu is a number written as text",
			policy:       map[string]interface{}{"agent.limits.collection.cpu": "50"},
			wantErrParts: []string{limitsErr, cpuErr, cpuRule},
		},
		{
			name:         "go_max_procs is not a number",
			policy:       map[string]interface{}{"agent.limits.go_max_procs": "abc"},
			wantErrParts: []string{limitsErr},
		},
		{
			name: "cpu is invalid and the agent tags change",
			policy: map[string]interface{}{
				"agent.limits.collection.cpu": 101,
				"agent.tags":                  []string{"new-tag"},
			},
			wantErrParts: []string{limitsErr, cpuErr, cpuRule},
		},
		{
			// The new Fleet hosts fail validation because the agent has no API key.
			name: "cpu is invalid and the Fleet client config is invalid",
			policy: map[string]interface{}{
				"agent.limits.collection.cpu": 101,
				"fleet.hosts":                 []string{"http://new.fleet.example.com"},
			},
			setters:      []actions.ClientSetter{&testSetter{}},
			wantErrParts: []string{limitsErr, cpuErr, fleetClientErr},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log, _ := loggertest.New(tt.name)

			ch := make(chan coordinator.ConfigChange, 1)
			tacker := &testAcker{}
			action := &fleetapi.ActionPolicyChange{
				ActionID:   "invalid-limits",
				ActionType: "POLICY_CHANGE",
				Data:       fleetapi.ActionPolicyChangeData{Policy: tt.policy},
			}

			// The mocks have no expectations, so any call to them fails the test.
			agentInfo := info.NewMockAgent(t)
			logLevelSetter := newMockLogLevelSetter(t)
			untouchedStateStore := &mockStateStore{}
			capture := &captureStore{}

			handler := NewPolicyChangeHandler(log, agentInfo, nil, configuration.DefaultConfiguration(), capture, untouchedStateStore, ch, logLevelSetter, tt.setters...)
			original := configPatchFrom(handler.config)

			err := handler.Handle(context.Background(), action, tacker)

			require.Error(t, err)
			for _, part := range tt.wantErrParts {
				assert.ErrorContains(t, err, part)
			}
			assert.Nil(t, capture.saved, "fleet.enc must not be written")
			assert.Empty(t, ch, "policyChange must not be queued")
			assert.Empty(t, tacker.Items(), "Fleet must not be ACKed")
			assert.Equal(t, original, configPatchFrom(handler.config), "h.config must be unchanged")
			untouchedStateStore.AssertExpectations(t)
		})
	}
}

// TestPolicyChangeLimitsKeyRemovedAccepted makes sure that a policy without the CPU limit is accepted and saved
// after a policy that had one. Omitting the setting is a valid request to turn the limit off.
func TestPolicyChangeLimitsKeyRemovedAccepted(t *testing.T) {
	log, _ := loggertest.New(t.Name())

	ch := make(chan coordinator.ConfigChange, 1)
	stateStore := &mockStateStore{}
	stateStore.On("SaveAction", mock.Anything).Return(nil).Twice()
	capture := &captureStore{}
	defaultLogLevel := logger.DefaultLogLevel
	logLevelSetter := newMockLogLevelSetter(t)
	logLevelSetter.EXPECT().SetLogLevel(mock.Anything, &defaultLogLevel).Return(nil).Twice()
	handler := NewPolicyChangeHandler(log, &info.AgentInfo{}, nil, configuration.DefaultConfiguration(), capture, stateStore, ch, logLevelSetter)

	handle := func(id string, policy map[string]interface{}) {
		t.Helper()
		action := &fleetapi.ActionPolicyChange{
			ActionID:   id,
			ActionType: "POLICY_CHANGE",
			Data:       fleetapi.ActionPolicyChangeData{Policy: policy},
		}
		require.NoError(t, handler.Handle(context.Background(), action, noopacker.New()))
		require.Len(t, ch, 1, "policyChange must be queued")
		<-ch
	}

	handle("with-limit", map[string]interface{}{"agent.limits.collection.cpu": 50})
	handle("without-limit", map[string]interface{}{"agent.limits.go_max_procs": 2})
	assert.NotEmpty(t, capture.saved, "fleet.enc must be written")
}
