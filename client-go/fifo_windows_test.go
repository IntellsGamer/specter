//go:build windows

package main

import "errors"

func makeFIFO(path string) error {
	return errors.New("no FIFO on Windows")
}
