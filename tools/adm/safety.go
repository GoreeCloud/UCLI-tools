package main

import (
	"fmt"
	"syscall"
)

type permanentError struct{ message string }

func (e permanentError) Error() string { return e.message }
func permanent(s string) error         { return permanentError{s} }
func statusError(code int) error {
	s := fmt.Sprintf("HTTP %d", code)
	if code == 408 || code == 429 || code >= 500 && code <= 599 {
		return fmt.Errorf("%s", s)
	}
	return permanent(s)
}
func checkSpace(dir string, need int64) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	// Divide before comparison to avoid block-count multiplication overflow.
	if need < 0 || st.Bsize <= 0 {
		return permanent("invalid space estimate")
	}
	blocks := uint64(need / int64(st.Bsize))
	if need%int64(st.Bsize) != 0 {
		blocks++
	}
	if blocks > st.Bavail {
		return permanent("insufficient free disk space for transfer and assembly")
	}
	return nil
}
