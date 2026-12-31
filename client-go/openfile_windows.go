//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
)

// readRegularFile reads path after refusing a non-regular
// file. Windows has no FIFO open-block hazard of the Unix
// kind for named pipes opened by path here.
func readRegularFile(path string) ([]byte, error) {
	f, err := os.Open(path)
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
