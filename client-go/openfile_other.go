//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// readRegularFile reads path without blocking on a FIFO or
// device swapped in after a stat check: the open is
// non-blocking and the opened file itself must be regular.
func readRegularFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(f)
}
