//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
)

// readRegularFile reads at most limit bytes from path,
// refusing a non-regular file before opening it: opening a
// named pipe by path can block or connect to a pipe server,
// so the type check must precede the open. The opened file
// is checked again for a swap between the two. A file
// longer than the limit is an error, never a silent
// truncation.
func readRegularFile(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	} else if !before.Mode().IsRegular() {
		// Lstat, not Stat: a reparse point swapped in
		// for the config must not redirect the open to
		// a named pipe, whose open can block.
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(before, fi) {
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
