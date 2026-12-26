// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package upgrade

import (
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elastic/beats/v7/pkg/transport/httpcommon"
	"github.com/elastic/beats/v7/pkg/transport/tlscommon"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/paths/pathstest"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact"
	"github.com/elastic/elastic-agent/internal/pkg/agent/application/upgrade/artifact/download"
	"github.com/elastic/elastic-agent/internal/pkg/testutils/fipsutils"
	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/core/logger/loggertest"
	"github.com/elastic/elastic-agent/pkg/upgrade/details"
	agtversion "github.com/elastic/elastic-agent/pkg/version"
	"github.com/elastic/elastic-agent/testing/pgptest"
)

func TestDownloaderWithProxyKeepsConfiguredSettings(t *testing.T) {
	configured, err := httpcommon.NewProxyURIFromString("http://configured.example:3128")
	require.NoError(t, err)
	override, err := httpcommon.NewProxyURIFromString("http://override.example:8080")
	require.NoError(t, err)

	log, _ := loggertest.New(t.Name())
	settings := &artifact.Config{}
	settings.Proxy.URL = configured
	settings.Proxy.Disable = true
	upgrader := &Upgrader{log: log, settings: settings, fleetServerURI: "https://fleet.example"}

	d, ok := upgrader.downloaderWithProxy(override).(*artifactDownloader)
	require.True(t, ok)

	assert.Same(t, override, d.settings.Proxy.URL)
	assert.False(t, d.settings.Proxy.Disable, "an explicit proxy must win over proxy_disable")
	assert.Equal(t, "https://fleet.example", d.fleetServerURI)

	assert.Same(t, configured, settings.Proxy.URL, "the stored configuration must not change")
	assert.True(t, settings.Proxy.Disable, "the stored configuration must not change")
}

func TestUpgradeProxyOptionDownloadsThroughProxy(t *testing.T) {
	fipsutils.SkipIfFIPSOnly(t, "test uses an OpenPGP key which results in a SHA-1 violation")

	pathstest.SetTop(t, t.TempDir())
	require.NoError(t, os.MkdirAll(paths.Data(), 0o755))
	pathstest.SetDownloads(t, filepath.Join(t.TempDir(), "downloads"))

	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	_, err := io.WriteString(gzw, "signed artifact content")
	require.NoError(t, err)
	require.NoError(t, gzw.Close())
	archive := buf.Bytes()
	pgpKey, signature := pgptest.Sign(t, bytes.NewReader(archive))

	target, err := artifact.New("elastic-agent", false, agtversion.NewParsedSemVer(1, 2, 3, "", ""), "linux", "amd64")
	require.NoError(t, err)

	files := map[string][]byte{
		"/beats/elastic-agent/" + target.FileName():             archive,
		"/beats/elastic-agent/" + target.FileName() + ".sha512": []byte(fmt.Sprintf("%x %s", sha512.Sum512(archive), target.FileName())),
		"/beats/elastic-agent/" + target.FileName() + ".asc":    signature,
	}
	var served atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, ok := files[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		served.Add(1)
		http.ServeContent(w, r, r.URL.Path, time.Time{}, bytes.NewReader(file))
	}))
	t.Cleanup(upstream.Close)

	// The source host does not resolve, so the download can only succeed
	// when the connection goes through the proxy given with the option.
	const source = "https://artifacts.invalid"
	proxy := newConnectProxy(t, upstream.Listener.Addr().String())

	log, _ := loggertest.New(t.Name())
	settings := &artifact.Config{
		TargetDirectory:        paths.Downloads(),
		RetrySleepInitDuration: time.Millisecond,
		HTTPTransportSettings: httpcommon.HTTPTransportSettings{
			Timeout: time.Second,
			TLS:     &tlscommon.Config{VerificationMode: tlscommon.VerifyNone},
		},
	}
	upgrader := &Upgrader{log: log, settings: settings}

	var opts upgradeOptions
	WithProxyURL(proxy)(&opts)
	require.NotNil(t, opts.proxyURL)

	d, ok := upgrader.downloaderWithProxy(opts.proxyURL).(*artifactDownloader)
	require.True(t, ok)
	d.getPGPSources = func(_ *logger.Logger, _ string, _ *agtversion.ParsedSemVer, pgpSources []string) []string {
		return pgpSources
	}

	// Without the override the same download fails.
	direct := newArtifactDownloader(settings, log)
	direct.getPGPSources = d.getPGPSources
	_, err = direct.downloadArtifact(t.Context(), target, []string{source}, details.NewDetails("1.2.3", details.StateRequested, ""), false, true, download.PgpSourceRawPrefix+string(pgpKey))
	require.Error(t, err)
	require.Zero(t, served.Load())

	path, err := d.downloadArtifact(t.Context(), target, []string{source}, details.NewDetails("1.2.3", details.StateRequested, ""), false, true, download.PgpSourceRawPrefix+string(pgpKey))
	require.NoError(t, err)
	require.FileExists(t, path)
	require.NotZero(t, served.Load())
}
