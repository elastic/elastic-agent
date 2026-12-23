// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package storage

import (
	"reflect"

	"gopkg.in/yaml.v3"
)

// This is a temporary solution to avoid replacing the target file if the content of the replacement is contained in the target file.
// It only works for YAML files, since the only use case is for the default agent fleet config.
// Returns true only if the replacement configuration is already contained in the original.
func shouldSkipReplace(original []byte, replacement []byte) bool {
	replacementYaml := map[string]interface{}{}
	originalYaml := map[string]interface{}{}

	err := yaml.Unmarshal(replacement, &replacementYaml)
	if err != nil {
		return false
	}

	err = yaml.Unmarshal(original, &originalYaml)
	if err != nil {
		return false
	}

	return containsValue(originalYaml, replacementYaml)
}

// containsValue returns true when every value in replacement is present in original: maps are compared
// key by key (original may have extra keys), lists must appear in the original in the same order
// (original may have extra elements), and any other value must be equal.
//
// This intentionally does not use github.com/google/go-cmp: it calls reflect.Type.Method, which makes the
// Go linker keep every exported method of every reachable type and noticeably increases the binary size.
func containsValue(original, replacement interface{}) bool {
	switch r := replacement.(type) {
	case map[string]interface{}:
		o, ok := original.(map[string]interface{})
		if !ok {
			return false
		}
		for k, rv := range r {
			ov, found := o[k]
			if !found || !containsValue(ov, rv) {
				return false
			}
		}
		return true
	case []interface{}:
		o, ok := original.([]interface{})
		if !ok {
			return false
		}
		i := 0
		for _, ov := range o {
			if i < len(r) && containsValue(ov, r[i]) {
				i++
			}
		}
		return i == len(r)
	default:
		return reflect.DeepEqual(original, replacement)
	}
}
