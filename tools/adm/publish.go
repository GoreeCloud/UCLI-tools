package main

import (
	"errors"
	"os"
	"syscall"
)

// A successful rename fallback moves the verified assembly. Never use an
// ordinary replacement rename or a check-then-rename sequence.
func publishNoReplace(src, dst string) (moved bool, err error) {
	err = os.Link(src, dst)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOSYS) {
		return false, err
	}
	if err := renameNoReplace(src, dst); err != nil {
		return false, err
	}
	return true, nil
}
