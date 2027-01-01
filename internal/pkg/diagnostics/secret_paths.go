// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package diagnostics

import (
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/elastic/beats/v7/pkg/redact"
	"github.com/elastic/elastic-agent/pkg/control/v2/client"
)

const otelAgentComponentMarker = "/_agent-component/"

var beatReceiverInputKeys = []string{"inputs", "modules", "monitors", "protocols"}

// SecretRedactor applies policy secret_paths redaction at diagnostics/inspect
// time without mutating live agent or component configurations.
type SecretRedactor struct {
	rawPaths    []string
	otherPaths  []string
	inputRules  []inputSecretRule
	streamRules []streamSecretRule
	outputRules []outputSecretRule
}

type inputSecretRule struct {
	inputID   idMatcher
	streamIDs []idMatcher
	relPath   string
	rawPath   string
}

type streamSecretRule struct {
	inputID  idMatcher
	streamID idMatcher
	relPath  string
	rawPath  string
}

type outputSecretRule struct {
	outputName string
	outputType string
	relPath    string
	rawPath    string
}

type idMatcher struct {
	raw     string
	pattern *regexp.Regexp
}

func newIDMatcher(id string) idMatcher {
	if id == "" {
		return idMatcher{}
	}
	if !strings.Contains(id, "${") {
		return idMatcher{raw: id}
	}
	// Turn dynamic variable placeholders like "${kubernetes.container.id}" into
	// wildcards so expanded instances in computed/OTel/Beat configs still match.
	var b strings.Builder
	b.WriteString("^")
	rem := id
	for len(rem) > 0 {
		start := strings.Index(rem, "${")
		if start < 0 {
			b.WriteString(regexp.QuoteMeta(rem))
			break
		}
		b.WriteString(regexp.QuoteMeta(rem[:start]))
		end := strings.Index(rem[start+2:], "}")
		if end < 0 {
			b.WriteString(regexp.QuoteMeta(rem[start:]))
			break
		}
		b.WriteString(".+")
		rem = rem[start+2+end+1:]
	}
	b.WriteString("$")
	return idMatcher{raw: id, pattern: regexp.MustCompile(b.String())}
}

func (m idMatcher) isEmpty() bool {
	return m.raw == ""
}

func (m idMatcher) matches(id string) bool {
	if m.raw == "" || id == "" {
		return false
	}
	if m.pattern != nil {
		return m.pattern.MatchString(id)
	}
	return m.raw == id
}

func (m idMatcher) regexBody() string {
	if m.pattern != nil {
		return strings.TrimSuffix(strings.TrimPrefix(m.pattern.String(), "^"), "$")
	}
	return regexp.QuoteMeta(m.raw)
}

func matchesIDPair(combined string, a, b idMatcher) bool {
	if combined == "" || a.isEmpty() || b.isEmpty() {
		return false
	}
	if a.pattern == nil && b.pattern == nil {
		return combined == a.raw+"-"+b.raw
	}
	re, err := regexp.Compile("^" + a.regexBody() + "-" + b.regexBody() + "$")
	if err != nil {
		return false
	}
	return re.MatchString(combined)
}

// NewSecretRedactor inspects a pre-substitution policy map's secret_paths and
// indexes each path by input, stream, and output identity so it can redact both
// raw policies and reshaped computed/OTel/Beat configs.
func NewSecretRedactor(policy map[string]any, errOut io.Writer) *SecretRedactor {
	if policy == nil {
		return nil
	}
	secretPaths := extractSecretPaths(policy, errOut)
	if len(secretPaths) == 0 {
		return nil
	}

	r := &SecretRedactor{
		rawPaths: secretPaths,
	}

	inputs := asMapSlice(policy["inputs"])
	outputs, _ := policy["outputs"].(map[string]any)

	for _, sp := range secretPaths {
		if rest, ok := strings.CutPrefix(sp, "inputs."); ok {
			if r.indexInputSecret(sp, rest, inputs) {
				continue
			}
		}
		if rest, ok := strings.CutPrefix(sp, "outputs."); ok {
			r.indexOutputSecret(sp, rest, outputs)
			r.otherPaths = append(r.otherPaths, sp)
			continue
		}
		r.otherPaths = append(r.otherPaths, sp)
	}

	return r
}

func (r *SecretRedactor) indexInputSecret(sp, rest string, inputs []map[string]any) bool {
	idxStr, afterInput, hasAfter := strings.Cut(rest, ".")
	if !hasAfter {
		return false
	}
	inputIdx, err := strconv.Atoi(idxStr)
	if err != nil || inputIdx < 0 || inputIdx >= len(inputs) {
		return false
	}
	inputMap := inputs[inputIdx]
	inputID, _ := inputMap["id"].(string)
	inputMatcher := newIDMatcher(inputID)

	if streamRest, ok := strings.CutPrefix(afterInput, "streams."); ok {
		streamIdxStr, relPath, hasRel := strings.Cut(streamRest, ".")
		streamIdx, err := strconv.Atoi(streamIdxStr)
		if err == nil && hasRel {
			streams := asMapSlice(inputMap["streams"])
			var streamID string
			if streamIdx >= 0 && streamIdx < len(streams) {
				streamID, _ = streams[streamIdx]["id"].(string)
			}
			r.streamRules = append(r.streamRules, streamSecretRule{
				inputID:  inputMatcher,
				streamID: newIDMatcher(streamID),
				relPath:  relPath,
				rawPath:  sp,
			})
			return true
		}
	}

	var streamMatchers []idMatcher
	for _, s := range asMapSlice(inputMap["streams"]) {
		if sID, _ := s["id"].(string); sID != "" {
			streamMatchers = append(streamMatchers, newIDMatcher(sID))
		}
	}
	r.inputRules = append(r.inputRules, inputSecretRule{
		inputID:   inputMatcher,
		streamIDs: streamMatchers,
		relPath:   afterInput,
		rawPath:   sp,
	})
	return true
}

func (r *SecretRedactor) indexOutputSecret(sp, rest string, outputs map[string]any) {
	outputName, relPath := splitOutputPath(outputs, rest)
	if outputName == "" || relPath == "" {
		return
	}
	var outputType string
	if outMap, ok := outputs[outputName].(map[string]any); ok {
		outputType, _ = outMap["type"].(string)
	}
	r.outputRules = append(r.outputRules, outputSecretRule{
		outputName: outputName,
		outputType: outputType,
		relPath:    relPath,
		rawPath:    sp,
	})
}

func splitOutputPath(outputs map[string]any, rest string) (string, string) {
	if outputs != nil {
		for end := len(rest); end > 0; {
			dot := strings.LastIndex(rest[:end], ".")
			if dot < 0 {
				break
			}
			candidate := rest[:dot]
			if _, ok := outputs[candidate]; ok {
				return candidate, rest[dot+1:]
			}
			end = dot
		}
	}
	name, rel, ok := strings.Cut(rest, ".")
	if !ok {
		return "", ""
	}
	return name, rel
}

// RedactPolicySecrets redacts all paths listed in policy's secret_paths in place.
func RedactPolicySecrets(policy map[string]any, errOut io.Writer) {
	if r := NewSecretRedactor(policy, errOut); r != nil {
		r.RedactRawPolicy(policy)
	}
}

// RedactRawPolicy redacts exact secret_paths on an unexpanded policy document
// such as pre-config.yaml or `elastic-agent inspect`.
func (r *SecretRedactor) RedactRawPolicy(doc map[string]any) {
	if r == nil || doc == nil {
		return
	}
	for _, sp := range r.rawPaths {
		redactPath(doc, sp)
	}
}

// RedactComputedPolicy redacts a variable-substituted policy (computed-config.yaml
// or `inspect --variables`), matching inputs and streams by ID so dynamic input
// expansion shifting array indices cannot cause missed or misdirected redaction.
func (r *SecretRedactor) RedactComputedPolicy(doc map[string]any) {
	if r == nil || doc == nil {
		return
	}
	for _, sp := range r.otherPaths {
		redactPath(doc, sp)
	}

	inputs := asMapSlice(doc["inputs"])
	for _, rule := range r.inputRules {
		if rule.inputID.isEmpty() {
			redactPath(doc, rule.rawPath)
			continue
		}
		for _, inputMap := range inputs {
			id, _ := inputMap["id"].(string)
			if rule.inputID.matches(id) {
				redactPath(inputMap, rule.relPath)
			}
		}
	}

	for _, rule := range r.streamRules {
		if rule.inputID.isEmpty() && rule.streamID.isEmpty() {
			redactPath(doc, rule.rawPath)
			continue
		}
		for _, inputMap := range inputs {
			inputID, _ := inputMap["id"].(string)
			if !rule.inputID.isEmpty() && !rule.inputID.matches(inputID) {
				continue
			}
			for _, streamMap := range asMapSlice(inputMap["streams"]) {
				streamID, _ := streamMap["id"].(string)
				if rule.streamID.isEmpty() || rule.streamID.matches(streamID) {
					redactPath(streamMap, rule.relPath)
				}
			}
		}
	}
}

// RedactBeatConfig redacts beat-rendered-config.yml documents produced by Beats.
func (r *SecretRedactor) RedactBeatConfig(doc map[string]any) {
	if r == nil || doc == nil {
		return
	}
	for _, item := range asMapSlice(doc["inputs"]) {
		r.redactStreamItem(item, "")
	}
	if outputs, ok := doc["outputs"].(map[string]any); ok {
		for _, rule := range r.outputRules {
			redactPath(outputs, rule.relPath)
			if rule.outputType != "" {
				if typed, ok := outputs[rule.outputType].(map[string]any); ok {
					redactPath(typed, rule.relPath)
				}
			}
		}
	}
}

// RedactOtelConfig redacts otel-merged.yaml and edot/otel-merged-actual.yaml.
func (r *SecretRedactor) RedactOtelConfig(doc map[string]any) {
	if r == nil || doc == nil {
		return
	}
	if receivers, ok := doc["receivers"].(map[string]any); ok {
		for receiverKey, receiverVal := range receivers {
			receiverMap, ok := receiverVal.(map[string]any)
			if !ok {
				continue
			}
			var suffix string
			if idx := strings.LastIndex(receiverKey, "/"); idx >= 0 {
				if unescaped, err := url.PathUnescape(receiverKey[idx+1:]); err == nil {
					suffix = unescaped
				} else {
					suffix = receiverKey[idx+1:]
				}
			}
			for _, sectionVal := range receiverMap {
				sectionMap, ok := sectionVal.(map[string]any)
				if !ok {
					continue
				}
				for _, listKey := range beatReceiverInputKeys {
					for _, item := range asMapSlice(sectionMap[listKey]) {
						r.redactStreamItem(item, suffix)
					}
				}
			}
		}
	}

	for _, section := range []string{"exporters", "extensions"} {
		components, ok := doc[section].(map[string]any)
		if !ok {
			continue
		}
		for compKey, compVal := range components {
			_, after, ok := strings.Cut(compKey, otelAgentComponentMarker)
			if !ok {
				continue
			}
			outputName := after
			if unescaped, err := url.PathUnescape(after); err == nil {
				outputName = unescaped
			}
			for _, rule := range r.outputRules {
				if rule.outputName == outputName {
					redactPath(compVal, rule.relPath)
				}
			}
		}
	}
}

func (r *SecretRedactor) redactStreamItem(item map[string]any, receiverSuffix string) {
	itemID, _ := item["id"].(string)

	for _, rule := range r.streamRules {
		matched := false
		if itemID != "" {
			matched = rule.streamID.matches(itemID)
		} else if receiverSuffix != "" && receiverSuffix != "single" && !rule.inputID.isEmpty() && !rule.streamID.isEmpty() {
			matched = matchesIDPair(receiverSuffix, rule.inputID, rule.streamID)
		} else if rule.streamID.isEmpty() {
			matched = true
		}
		if matched {
			redactPath(item, rule.relPath)
		}
	}

	for _, rule := range r.inputRules {
		matched := false
		if itemID != "" {
			if rule.inputID.matches(itemID) {
				matched = true
			} else {
				for _, sID := range rule.streamIDs {
					if sID.matches(itemID) {
						matched = true
						break
					}
				}
			}
		} else if receiverSuffix != "" {
			for _, sID := range rule.streamIDs {
				if matchesIDPair(receiverSuffix, rule.inputID, sID) {
					matched = true
					break
				}
			}
		}
		if matched {
			redactPath(item, rule.relPath)
		}
	}
}

// redactPath traverses node along dot-separated path and replaces the targeted
// value with redact.REDACTED. It handles map keys containing literal dots via
// right-to-left prefix matching with backtracking, and indexes slices in place
// without converting them to maps.
func redactPath(node any, p string) bool {
	if node == nil || p == "" {
		return false
	}

	switch cur := node.(type) {
	case map[string]any:
		if _, ok := cur[p]; ok {
			cur[p] = redact.REDACTED
			return true
		}
		for end := len(p); end > 0; {
			dot := strings.LastIndex(p[:end], ".")
			if dot < 0 {
				break
			}
			key := p[:dot]
			if child, ok := cur[key]; ok {
				if redactPath(child, p[dot+1:]) {
					return true
				}
			}
			end = dot
		}
		return false

	case map[string]string:
		if _, ok := cur[p]; ok {
			cur[p] = redact.REDACTED
			return true
		}
		return false

	case []any:
		seg, rest, hasRest := strings.Cut(p, ".")
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= len(cur) {
			return false
		}
		if !hasRest {
			cur[idx] = redact.REDACTED
			return true
		}
		return redactPath(cur[idx], rest)

	case []string:
		if strings.Contains(p, ".") {
			return false
		}
		idx, err := strconv.Atoi(p)
		if err != nil || idx < 0 || idx >= len(cur) {
			return false
		}
		cur[idx] = redact.REDACTED
		return true

	case []map[string]any:
		seg, rest, hasRest := strings.Cut(p, ".")
		if !hasRest {
			return false
		}
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= len(cur) {
			return false
		}
		return redactPath(cur[idx], rest)

	default:
		return false
	}
}

func extractSecretPaths(policy map[string]any, errOut io.Writer) []string {
	raw, ok := policy[redactionSecretPathsKey]
	if !ok || raw == nil {
		return nil
	}

	switch vals := raw.(type) {
	case []string:
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			s, ok := v.(string)
			if !ok {
				if errOut != nil {
					fmt.Fprintf(errOut, "[WARNING] Ignoring non-string entry in %s: %v\n", redactionSecretPathsKey, v)
				}
				continue
			}
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		if errOut != nil {
			fmt.Fprintf(errOut, "[WARNING] Ignoring invalid %s field (expected array, got %T)\n", redactionSecretPathsKey, raw)
		}
		return nil
	}
}

func asMapSlice(v any) []map[string]any {
	switch s := v.(type) {
	case []map[string]any:
		return s
	case []any:
		out := make([]map[string]any, 0, len(s))
		for _, elem := range s {
			if m, ok := elem.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func buildSecretRedactor(agentDiag []client.DiagnosticFileResult, errOut io.Writer) *SecretRedactor {
	var raw []byte
	for _, filename := range []string{"pre-config.yaml", "computed-config.yaml"} {
		for _, ad := range agentDiag {
			if ad.Filename == filename {
				raw = ad.Content
				break
			}
		}
		if raw != nil {
			break
		}
	}
	if len(raw) == 0 {
		return nil
	}
	var policy map[string]any
	if err := yaml.Unmarshal(raw, &policy); err != nil {
		return nil
	}
	return NewSecretRedactor(policy, errOut)
}

func redactFileSecrets(fullFilePath string, unmarshalled any, redactor *SecretRedactor, errOut io.Writer) {
	doc, ok := unmarshalled.(map[string]any)
	if !ok {
		return
	}

	switch {
	case fullFilePath == "pre-config.yaml":
		if redactor != nil {
			redactor.RedactRawPolicy(doc)
		} else {
			RedactPolicySecrets(doc, errOut)
		}
	case fullFilePath == "computed-config.yaml":
		if redactor != nil {
			redactor.RedactComputedPolicy(doc)
		} else {
			RedactPolicySecrets(doc, errOut)
		}
	case isOtelConfigFile(fullFilePath):
		if redactor != nil {
			redactor.RedactOtelConfig(doc)
		}
	case isBeatRenderedConfigFile(fullFilePath):
		if redactor != nil {
			redactor.RedactBeatConfig(doc)
		}
	default:
		if _, hasSecretPaths := doc[redactionSecretPathsKey]; hasSecretPaths {
			RedactPolicySecrets(doc, errOut)
		}
	}
}

func isOtelConfigFile(filePath string) bool {
	base := path.Base(filePath)
	return base == "otel-merged.yaml" || base == "otel-merged-actual.yaml"
}

func isBeatRenderedConfigFile(filePath string) bool {
	return path.Base(filePath) == "beat-rendered-config.yml"
}
