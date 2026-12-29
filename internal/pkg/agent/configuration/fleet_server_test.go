// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package configuration

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/elastic/beats/v7/pkg/transport/tlscommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/errors"
)

func TestElasticsearchFromConnStr(t *testing.T) {
	testcases := []struct {
		name     string
		conn     string
		token    string
		path     string
		insecure bool
		es       Elasticsearch
		err      error
	}{{
		name:     "ok",
		conn:     "https://localhost:9200",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"localhost:9200"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "ok with path",
		conn:     "https://localhost:9200",
		token:    "",
		path:     "/path/to/token",
		insecure: false,
		es: Elasticsearch{
			Protocol:         "https",
			Hosts:            []string{"localhost:9200"},
			ServiceTokenPath: "/path/to/token",
		},
		err: nil,
	}, {
		name:     "no token or path",
		conn:     "https://localhost:9200",
		token:    "",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("invalid connection string: must include a service token"),
	}, {
		name:     "http connection",
		conn:     "http://localhost:9200",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "http",
			Hosts:        []string{"localhost:9200"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "insecure https",
		conn:     "https://localhost:9200",
		token:    "my-token",
		path:     "",
		insecure: true,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"localhost:9200"},
			ServiceToken: "my-token",
			TLS: &tlscommon.Config{
				VerificationMode: tlscommon.VerifyNone,
			},
		},
		err: nil,
	}, {
		name:     "http connection without port defaults to 80",
		conn:     "http://localhost",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "http",
			Hosts:        []string{"localhost:80"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "https connection without port defaults to 443",
		conn:     "https://localhost",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"localhost:443"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "multiple hosts",
		conn:     "https://es1:9200,https://es2:9200, https://es3:9243",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"es1:9200", "es2:9200", "es3:9243"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "multiple hosts without port default per scheme",
		conn:     "https://es1,https://es2:9200,https://es3",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"es1:443", "es2:9200", "es3:443"},
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "multiple hosts with shared path",
		conn:     "http://es1:9200/prefix,http://es2:9200/prefix",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "http",
			Hosts:        []string{"es1:9200", "es2:9200"},
			Path:         "/prefix",
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "multiple hosts with mixed schemes",
		conn:     "https://es1:9200,http://es2:9200",
		token:    "my-token",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("invalid connection string: all hosts must use the same scheme and path"),
	}, {
		name:     "multiple hosts with different paths",
		conn:     "https://es1:9200/a,https://es2:9200/b",
		token:    "my-token",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("invalid connection string: all hosts must use the same scheme and path"),
	}, {
		name:     "encoded comma in path",
		conn:     "https://es1:9200/tenant%2Cblue",
		token:    "my-token",
		path:     "",
		insecure: false,
		es: Elasticsearch{
			Protocol:     "https",
			Hosts:        []string{"es1:9200"},
			Path:         "/tenant,blue",
			ServiceToken: "my-token",
		},
		err: nil,
	}, {
		name:     "trailing comma",
		conn:     "https://es1:9200,",
		token:    "my-token",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("invalid connection string: scheme must be http or https"),
	}, {
		name:     "file schema",
		conn:     "file:///path/to/socket",
		token:    "my-token",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("invalid connection string: scheme must be http or https"),
	}, {
		name:     "bad conn string",
		conn:     "http://local host",
		token:    "my-token",
		path:     "",
		insecure: false,
		es:       Elasticsearch{},
		err:      errors.New("parse \"http://local host\": invalid character \" \" in host name"),
	}}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			es, err := ElasticsearchFromConnStr(tc.conn, tc.token, tc.path, tc.insecure)
			if tc.err != nil {
				assert.EqualError(t, err, tc.err.Error())
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.es, es)
		})
	}
}
