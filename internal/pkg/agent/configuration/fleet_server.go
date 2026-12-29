// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package configuration

import (
	"net"
	"net/url"
	"strings"

	"github.com/elastic/beats/v7/pkg/transport/tlscommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
)

// FleetServerConfig is the configuration written so Elastic Agent can run Fleet Server.
type FleetServerConfig struct {
	Bootstrap    bool                     `config:"bootstrap" yaml:"bootstrap,omitempty"`
	Policy       *FleetServerPolicyConfig `config:"policy" yaml:"policy,omitempty"`
	Output       FleetServerOutputConfig  `config:"output" yaml:"output,omitempty"`
	Host         string                   `config:"host" yaml:"host,omitempty"`
	Port         uint16                   `config:"port" yaml:"port,omitempty"`
	InternalPort uint16                   `config:"internal_port" yaml:"internal_port,omitempty"`
	TLS          *tlscommon.ServerConfig  `config:"ssl" yaml:"ssl,omitempty"`
}

// FleetServerPolicyConfig is the configuration for the policy Fleet Server should run on.
type FleetServerPolicyConfig struct {
	ID string `config:"id"`
}

// FleetServerOutputConfig is the connection for Fleet Server to call to Elasticsearch.
type FleetServerOutputConfig struct {
	Elasticsearch Elasticsearch `config:"elasticsearch" yaml:"elasticsearch"`
}

// Elasticsearch is the configuration for fleet-server's connection to elasticsearch.
// Note that these keys may be injected into policy output by fleet-server.
// The following TLS options may be set in bootstrap:
// - VerificationMode
// - CAs
// - CATrustedFingerprint
// - CertificateConfig.Certificate AND CertificateConfig.Key
// If an attribute is added to this struct, or another TLS attribute is passed  ensure that it is handled as part of the bootstrap config handler in fleet-server/internal/pkg/server/agent.go
type Elasticsearch struct {
	Protocol         string            `config:"protocol" yaml:"protocol"`
	Hosts            []string          `config:"hosts" yaml:"hosts"`
	Path             string            `config:"path" yaml:"path,omitempty"`
	ServiceToken     string            `config:"service_token" yaml:"service_token,omitempty"`
	ServiceTokenPath string            `config:"service_token_path" yaml:"service_token_path,omitempty"`
	TLS              *tlscommon.Config `config:"ssl" yaml:"ssl,omitempty"`
	Headers          map[string]string `config:"headers" yaml:"headers,omitempty"`
	ProxyURL         string            `config:"proxy_url" yaml:"proxy_url,omitempty"`
	ProxyDisable     bool              `config:"proxy_disable" yaml:"proxy_disable"`
	ProxyHeaders     map[string]string `config:"proxy_headers" yaml:"proxy_headers"`
}

// ElasticsearchFromConnStr returns an Elasticsearch configuration from the connection string.
// The connection string is either a single URL or a comma separated list of URLs.
// All URLs in a list must use the same scheme and the same path.
func ElasticsearchFromConnStr(conn string, serviceToken, serviceTokenPath string, insecure bool) (Elasticsearch, error) {
	var (
		scheme, path string
		hosts        []string
	)
	for i, entry := range strings.Split(conn, ",") {
		entry = strings.TrimSpace(entry)
		u, err := url.Parse(entry)
		if err != nil {
			return Elasticsearch{}, err
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return Elasticsearch{}, errors.New("invalid connection string: scheme must be http or https")
		}
		if u.Host == "" {
			return Elasticsearch{}, errors.New("invalid connection string: must include a host")
		}
		if i == 0 {
			scheme, path = u.Scheme, u.Path
		} else if u.Scheme != scheme || u.Path != path {
			return Elasticsearch{}, errors.New("invalid connection string: all hosts must use the same scheme and path")
		}
		host := u.Host
		if u.Port() == "" {
			// Without an explicit port, use the scheme's default so the host is complete.
			defaultPort := "80"
			if u.Scheme == "https" {
				defaultPort = "443"
			}
			host = net.JoinHostPort(u.Hostname(), defaultPort)
		}
		hosts = append(hosts, host)
	}
	cfg := Elasticsearch{
		Protocol: scheme,
		Hosts:    hosts,
		Path:     path,
		TLS:      nil,
	}
	if insecure {
		cfg.TLS = &tlscommon.Config{
			VerificationMode: tlscommon.VerifyNone,
		}
	}
	if serviceToken == "" && serviceTokenPath == "" {
		return Elasticsearch{}, errors.New("invalid connection string: must include a service token")
	}
	cfg.ServiceToken = serviceToken
	cfg.ServiceTokenPath = serviceTokenPath
	return cfg, nil
}
