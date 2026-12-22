// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package common

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeFiles writes the files, with paths relative to dir, creating directories as needed.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755), "creating directory for %s", name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644), "writing %s", name)
	}
}

func TestGetDependentModules_union_of_platforms(t *testing.T) {
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOWORK", "off")

	dir := t.TempDir()
	files := map[string]string{
		"go.mod": `module example.test/app

go 1.21

require (
	example.test/always v0.0.0
	example.test/notdarwin v0.0.0
	example.test/onlydarwin v0.0.0
	example.test/onlyfips v0.0.0
)

replace (
	example.test/always => ./always
	example.test/notdarwin => ./notdarwin
	example.test/onlydarwin => ./onlydarwin
	example.test/onlyfips => ./onlyfips
)
`,
		"main.go": "package main\n\nimport _ \"example.test/always\"\n\nfunc main() {}\n",
		// A file that is built on every platform but darwin: it is not built
		// if the tags of all the platforms are set at once.
		"notdarwin.go": "//go:build !darwin\n\npackage main\n\nimport _ \"example.test/notdarwin\"\n",
		"darwin.go":    "//go:build darwin\n\npackage main\n\nimport _ \"example.test/onlydarwin\"\n",
		"fips.go":      "//go:build requirefips\n\npackage main\n\nimport _ \"example.test/onlyfips\"\n",
	}
	for _, name := range []string{"always", "notdarwin", "onlydarwin", "onlyfips"} {
		files[name+"/go.mod"] = "module example.test/" + name + "\n\ngo 1.21\n"
		files[name+"/"+name+".go"] = "package " + name + "\n"
	}
	writeFiles(t, dir, files)

	tests := []struct {
		name string
		tags []string
		want []string
	}{
		{
			name: "no_additional_tags",
			want: []string{"example.test/always", "example.test/notdarwin", "example.test/onlydarwin"},
		},
		{
			name: "additional_tag",
			tags: []string{"requirefips"},
			want: []string{"example.test/always", "example.test/notdarwin", "example.test/onlydarwin", "example.test/onlyfips"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := getDependentModules(dir, make(map[string]struct{}), tc.tags...)
			require.NoError(t, err, "listing the dependent modules")

			var got []string
			dec := json.NewDecoder(bytes.NewReader(out))
			for dec.More() {
				var m struct{ Path string }
				require.NoError(t, dec.Decode(&m), "decoding the module list")
				got = append(got, m.Path)
			}
			require.ElementsMatch(t, tc.want, got, "modules listed for tags %v", tc.tags)
		})
	}
}
