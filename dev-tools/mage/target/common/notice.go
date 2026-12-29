// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package common

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/elastic/elastic-agent/dev-tools/notice"

	"github.com/magefile/mage/sh"
)

func runCommand(cmd string, args ...string) error {
	s := strings.Join(append([]string{cmd}, args...), " ")
	fmt.Printf(">> %s\n", s)
	err := sh.Run(cmd, args...)
	if err != nil {
		return fmt.Errorf("failed running %s, please fix the issues reported: %w", s, err)
	}
	return nil
}

// Notice Generates NOTICE.txt and NOTICE-fips.txt
func Notice() (err error) {
	if err := generateNotice(notice.NoticeFilename); err != nil {
		return fmt.Errorf("failed to generate %s: %w", notice.NoticeFilename, err)
	}
	if err := generateNotice(notice.FIPSNoticeFilename, "requirefips"); err != nil {
		return fmt.Errorf("failed to generate %s: %w", notice.FIPSNoticeFilename, err)
	}
	return nil
}

// generateNotice generates a generateNotice file with the name outputFilename.
// see getDependentModules for use of additionalTags.
func generateNotice(outputFilename string, additionalTags ...string) error {
	// NOTE: this is not invoked through mg.Deps because
	// we want to always invoke it and guarantee that it runs
	// as mg.Deps does memoization
	if err := Tidy(); err != nil {
		return err
	}
	fmt.Printf("Generating %s...\n", outputFilename)
	if err := runCommand("go", "mod", "download"); err != nil {
		return err
	}

	goModPaths := []string{".", "./internal/edot", "./wrapper/windows/archive-proxy"}
	alreadyListedModulesMap := make(map[string]struct{})
	goListJSON := []byte{}
	for _, path := range goModPaths {
		modulesJSON, err := getDependentModules(path, alreadyListedModulesMap, additionalTags...)
		if err != nil {
			return fmt.Errorf("unable to fetch list of dependent modules in '%s': %w", filepath.Join(path, "go.mod"), err)
		}
		goListJSON = append(goListJSON, modulesJSON...)
	}

	// piping output of the first command to the second
	// similar to former Makefile implementation
	//
	// go list -m -json {modules} | go run go.elastic.co/go-licence-detector \
	// -includeIndirect \
	// -rules dev-tools/notice/rules.json \
	// -overrides dev-tools/notice/overrides.json \
	// -noticeTemplate dev-tools/notice/NOTICE.txt.tmpl \
	// -noticeOut {outputFilename} \
	// -depsOut ""
	licDetectCmd := exec.CommandContext(context.Background(), "go", "run", "go.elastic.co/go-licence-detector",
		"-includeIndirect",
		"-rules", "dev-tools/notice/rules.json",
		"-overrides", "dev-tools/notice/overrides.json",
		"-noticeTemplate", "dev-tools/notice/NOTICE.txt.tmpl",
		"-noticeOut", outputFilename,
		"-depsOut", "")

	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()

	var buf bytes.Buffer
	licDetectCmd.Stdin = bytes.NewReader(goListJSON)
	licDetectCmd.Stderr = &buf

	if err := licDetectCmd.Start(); err != nil {
		return fmt.Errorf("failed to start 'go-license-detector': %w", err)
	}

	w.Close()

	if err := licDetectCmd.Wait(); err != nil {
		// copy error to stdout, helpful if tool failed
		if _, cerr := io.Copy(os.Stdout, &buf); cerr != nil {
			return errors.Join(fmt.Errorf("failed to read stderr: %w", cerr), err)
		}
		return fmt.Errorf("failed to run 'go-license-detector': %w", err)
	}

	// cat dev-tools/notice/NOTICE.txt.append >> {outputFilename}
	const (
		infn = "dev-tools/notice/NOTICE.txt.append"
	)
	fmt.Printf(">> cat %s >> %s\n", infn, outputFilename)

	f, err := os.Open(infn)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", infn, err)
	}
	defer f.Close()

	out, err := os.OpenFile(outputFilename, os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", outputFilename, err)
	}

	defer func() {
		cerr := out.Close()
		if err == nil {
			err = cerr
		}
	}()

	if _, err := io.Copy(out, f); err != nil {
		return fmt.Errorf("failed to append file %s: %w", outputFilename, err)
	}

	// dos2unix {outputFilename}
	fmt.Printf(">> dos2unix %s\n", outputFilename)

	content, err := os.ReadFile(outputFilename)
	if err != nil {
		return fmt.Errorf("failed to read entire file %s: %w", outputFilename, err)
	}

	// Convert Windows-style line endings to Unix-style
	newContent := strings.ReplaceAll(string(content), "\r\n", "\n")

	err = os.WriteFile(outputFilename, []byte(newContent), 0644) //nolint:gosec // outputFilename is one of the notice file names set in this file, not user input
	if err != nil {
		return fmt.Errorf("failed to rewrite file using Unix-style line endings %s: %w", outputFilename, err)
	}

	return nil
}

// noticePlatforms are the platforms that Elastic Agent is built for. A
// dependency has to be in the notice file if it is linked on any of them.
var noticePlatforms = []struct{ goos, goarch string }{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"windows", "amd64"},
	{"windows", "arm64"},
}

// getDependentModules returns the unique list paths of modules that the
// specified module recursively depends on in its main module in the format
// output by "go list -m -json". If additionalTags are specified, only files
// that would be compiled with those build tags are examined.
//
// The dependencies are the union of those of each platform in noticePlatforms
// and of those found when the tags linux, darwin, windows, amd64 and arm64
// are all set at once. The second set alone misses the dependencies of files
// that are built for some platforms and excluded by the others, such as the
// files with a "!darwin" constraint.
func getDependentModules(goModPath string, alreadyListedModulesMap map[string]struct{}, additionalTags ...string) ([]byte, error) {
	allTags := append([]string{"linux", "darwin", "windows", "amd64", "arm64"}, additionalTags...)
	found, err := listDependencyModules(goModPath, "", "", allTags)
	if err != nil {
		return nil, err
	}
	for _, p := range noticePlatforms {
		platformModules, err := listDependencyModules(goModPath, p.goos, p.goarch, additionalTags)
		if err != nil {
			return nil, err
		}
		found = append(found, platformModules...)
	}

	// Deduplicate the list.
	modules := []string{}
	slices.Sort(found)
	for _, module := range slices.Compact(found) {
		if _, ok := alreadyListedModulesMap[module]; !ok {
			alreadyListedModulesMap[module] = struct{}{}
			modules = append(modules, module)
		}
	}

	listJSONArgs := []string{
		"list",
		"-m",
		"-json",
	}
	listJSONArgs = append(listJSONArgs, modules...)
	listJSONCmd := exec.CommandContext(context.Background(), "go", listJSONArgs...)
	listJSONCmd.Dir = goModPath

	fmt.Printf(">> %s: %s\n", filepath.Join(goModPath, "go.mod"), strings.Join(listJSONCmd.Args, " "))
	listJSONBytes, err := listJSONCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			fmt.Println(string(exitErr.Stderr))
		}
		return nil, fmt.Errorf("go list -m -json failed: %w", err)
	}

	return listJSONBytes, err
}

// listDependencyModules returns the paths of the modules that the packages of
// the module in goModPath depend on, other than the main module, when they
// are built with the given tags. If goos and goarch are not empty they set
// the target platform. Cgo is enabled so that the files that need it are
// included when cross-compiling.
func listDependencyModules(goModPath, goos, goarch string, tags []string) ([]string, error) {
	listDepsArgs := []string{
		"list",
		"-deps",
		"-f",
		"{{with .Module}}{{if not .Main}}{{if ne .Path \"github.com/elastic/elastic-agent\"}}{{.Path}}{{end}}{{end}}{{end}}",
	}
	if len(tags) != 0 {
		listDepsArgs = append(listDepsArgs, "-tags", strings.Join(tags, ","))
	}
	listDepsCmd := exec.CommandContext(context.Background(), "go", listDepsArgs...)
	listDepsCmd.Dir = goModPath
	if goos != "" {
		listDepsCmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=1")
	}

	fmt.Printf(">> %s: GOOS=%s GOARCH=%s %s\n", filepath.Join(listDepsCmd.Dir, "go.mod"), goos, goarch, strings.Join(listDepsCmd.Args, " "))
	listDepsOutput, err := listDepsCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) { // double pointer is necessary because Error() is defined on *exec.ExitError receiver
			fmt.Println(string(exitErr.Stderr))
		}
		return nil, fmt.Errorf("go list -deps ... failed: %w", err)
	}

	var modules []string
	for _, line := range bytes.Split(listDepsOutput, []byte("\n")) {
		if len(line) > 0 {
			modules = append(modules, string(line))
		}
	}
	return modules, nil
}
