// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package browserca

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func openCAFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// openNoFollow opens path below root without following any symlink. os.Root follows
// those that stay inside it, even with O_NOFOLLOW, so walk one component at a time.
func openNoFollow(root *os.Root, path string) (*os.File, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	for name := range strings.SplitSeq(filepath.ToSlash(path), "/") {
		fd, err := unix.Openat(int(f.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = f.Close()
		if err != nil {
			return nil, &fs.PathError{Op: "openat", Path: path, Err: err}
		}
		f = os.NewFile(uintptr(fd), path)
	}
	return f, nil
}

// Chown the opened inode, rejecting symlinks and hard-linked database files.
// Descriptor checks avoid a Stat/Lchown substitution race.
func chownDatabasePath(root *os.Root, path string, o *owner, directory bool) error {
	f, err := openNoFollow(root, path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if directory {
		if !info.IsDir() {
			return fmt.Errorf("database path %s is not a directory", path)
		}
	} else if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return fmt.Errorf("database path %s must be a regular file with one link", path)
	}
	return f.Chown(int(o.uid), int(o.gid))
}
