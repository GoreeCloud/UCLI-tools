package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const workMarker = "gcadm-state-v1"
const markerText = "GoreeCloud CLI-ADM recovery directory v1\n"

var segmentName = regexp.MustCompile(`^part-[0-9]{8}(\.sha256)?$`)
var pendingName = regexp.MustCompile(`^\.pending-[0-9]+$`)

func knownWorkEntry(name string) bool {
	return name == workMarker || name == "identity.json" || name == "assembled" || segmentName.MatchString(name) || pendingName.MatchString(name)
}
func inspectWork(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !knownWorkEntry(entry.Name()) || !entry.Type().IsRegular() {
			return nil, errors.New("unrecognized or unsafe recovery entry; inspect work directory")
		}
		st, err := entry.Info()
		if err != nil || st.Mode().Perm() != 0600 {
			return nil, errors.New("unsafe recovery file permissions")
		}
	}
	return entries, nil
}
func prepareWork(dir string, id identity) error {
	entries, err := inspectWork(dir)
	if err != nil {
		return err
	}
	marker := filepath.Join(dir, workMarker)
	if sameSize(marker, int64(len(markerText))) {
		b, err := os.ReadFile(marker)
		if err != nil || string(b) != markerText {
			return errors.New("invalid recovery marker")
		}
		return nil
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		return errors.New("invalid recovery marker")
	}
	// Only migrate unmarked v0.1 segmented state if its identity is exact.
	// An unmarked nonempty stream directory cannot be identified safely.
	if len(entries) > 0 {
		if id.Size <= 0 {
			return errors.New("unmarked recovery directory; inspect before use")
		}
		b, err := os.ReadFile(filepath.Join(dir, "identity.json"))
		expected, _ := json.Marshal(id)
		if err != nil || string(b) != string(expected) {
			return errors.New("unmarked or mismatched recovery directory; inspect before use")
		}
	}
	return atomicFile(dir, workMarker, func(f *os.File) error { _, err := f.WriteString(markerText); return err })
}
func cleanupWork(dir string) error {
	entries, err := inspectWork(dir)
	if err != nil {
		return err
	}
	// Never recursively delete directories or unknown files.
	for _, entry := range entries {
		if entry.Name() == workMarker {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, workMarker)); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil {
		return fmt.Errorf("recovery directory not empty: %w", err)
	}
	return nil
}
func chooseChunk(size int64) int64 {
	// Target roughly 32 pieces; deterministic regardless of thread count.
	const mib int64 = 1 << 20
	units := size / (32 * mib)
	if size%(32*mib) != 0 {
		units++
	}
	return min(256, max(1, units)) * mib
}
func removePending(dir string) error {
	entries, err := inspectWork(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
