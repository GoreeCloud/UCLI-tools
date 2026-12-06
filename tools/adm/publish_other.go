//go:build !android || !arm64

package main

import "syscall"

func renameNoReplace(src, dst string) error { return syscall.EOPNOTSUPP }
