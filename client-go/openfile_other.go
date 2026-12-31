//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// readRegularFile reads at most limit bytes from path
// without blocking on a FIFO or device swapped in after a
// stat check: the open is non-blocking and the opened file
// itself must be regular. A file longer than the limit is
// an error, never a silent truncation.
func readRegularFile(path string, limit int64) ([]byte, error) {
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
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// prepareMigratedTemp restricts a config migration temp
// file to the owner-only mode before config bytes are
// written into it.
func prepareMigratedTemp(tmp *os.File, target string,
	before os.FileInfo, mode os.FileMode) error {
	return tmp.Chmod(mode)
}

// prepareTicketTemp restricts a ticket cache temp file to
// the owner before ticket bytes are written into it.
func prepareTicketTemp(tmp *os.File) error {
	return tmp.Chmod(0600)
}
