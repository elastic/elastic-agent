// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build !windows

package browserca

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// maxStoreScanBytes bounds how much of a browser-controlled database is read.
const maxStoreScanBytes = 32 << 20

// hasManagedNickname reports whether the database of the browser home holds a
// certificate with the nickname prefix of the certificates Agent manages. Builds
// before the managed marker left stores with those certificates and no marker.
//
// It only reads bytes: it never runs certutil or loads NSS modules, which a browser
// user controls through pkcs11.txt. NSS stores nicknames as plain text, so a scan
// finds them. Traversal stays inside the home and the file must be a regular file.
func hasManagedNickname(home string) bool {
	root, err := os.OpenRoot(home)
	if err != nil {
		return false
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Join(".pki", "nssdb", "cert9.db"), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	prefix := []byte(nicknamePrefix)
	buf := make([]byte, 64<<10)
	carry := 0 // the end of the previous chunk, in case the prefix straddles two reads
	for read := int64(0); read < maxStoreScanBytes; {
		n, err := f.Read(buf[carry:])
		read += int64(n)
		end := carry + n
		if bytes.Contains(buf[:end], prefix) {
			return true
		}
		carry = min(len(prefix)-1, end)
		copy(buf, buf[end-carry:end])
		if err != nil {
			return false
		}
	}
	return false
}

func openCAFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// Chown the opened inode, rejecting symlinks and hard-linked database files.
// Root confines traversal; descriptor checks avoid a Stat/Lchown substitution race.
func chownDatabasePath(root *os.Root, path string, o *owner, directory bool) error {
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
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
