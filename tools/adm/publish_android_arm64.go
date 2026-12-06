//go:build android && arm64

package main

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Linux renameat2 with RENAME_NOREPLACE is atomic and is independent of
// hard-link permission. If unavailable, fail closed.
func renameNoReplace(src, dst string) error {
	oldp, err := syscall.BytePtrFromString(src)
	if err != nil {
		return err
	}
	newp, err := syscall.BytePtrFromString(dst)
	if err != nil {
		return err
	}
	atFDCWD := int(-100)
	const renameNoReplaceFlag = 1
	_, _, errno := syscall.Syscall6(syscall.SYS_RENAMEAT2, uintptr(atFDCWD), uintptr(unsafe.Pointer(oldp)), uintptr(atFDCWD), uintptr(unsafe.Pointer(newp)), renameNoReplaceFlag, 0)
	runtime.KeepAlive(oldp)
	runtime.KeepAlive(newp)
	if errno != 0 {
		return &os.LinkError{Op: "renameat2-noreplace", Old: src, New: dst, Err: errno}
	}
	return nil
}
