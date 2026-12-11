//go:build linux && !android

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

// managedDestination is an internal admission foundation, not a download mode.
// Its caller must obtain expectedMountID from a separately qualified, current
// mount observation. Kernel mount IDs are ephemeral, not enrolled device UUIDs.
// Hold the descriptor until the transaction ends; future writers must use it
// for every filesystem operation, never reconstruct an ordinary path.
type managedDestination struct {
	mount, relative string
	mountID         uint64
	dir             *os.File
	identity        managedIdentity
}

type managedIdentity struct{ dev, ino, mountID uint64 }

const managedDirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func managedMountID(r io.Reader) (uint64, error) {
	const limit = 16384
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) > limit || !utf8.Valid(b) {
		return 0, errors.New("managed fdinfo unavailable or excessive")
	}
	var id uint64
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "mnt_id:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "mnt_id:"))
		if found || len(fields) != 1 {
			return 0, errors.New("invalid managed mount ID")
		}
		for _, c := range fields[0] {
			if c < '0' || c > '9' {
				return 0, errors.New("invalid managed mount ID")
			}
		}
		id, err = strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 {
			return 0, errors.New("invalid managed mount ID")
		}
		found = true
	}
	if !found {
		return 0, errors.New("managed mount ID missing")
	}
	return id, nil
}

func managedStat(fd *os.File) (managedIdentity, syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(fd.Fd()), &st); err != nil {
		return managedIdentity{}, st, err
	}
	info, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", fd.Fd()))
	if err != nil {
		return managedIdentity{}, st, err
	}
	defer info.Close()
	id, err := managedMountID(info)
	return managedIdentity{uint64(st.Dev), uint64(st.Ino), id}, st, err
}

func managedComponents(path string, absolute bool) ([]string, error) {
	if path == "" || filepath.IsAbs(path) != absolute || filepath.Clean(path) != path || strings.ContainsRune(path, 0) || path == "/" || path == "." {
		return nil, errors.New("managed path must be canonical and nonempty")
	}
	if absolute {
		path = strings.TrimPrefix(path, "/")
	}
	parts := strings.Split(path, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, errors.New("invalid managed path component")
		}
	}
	return parts, nil
}

func managedChild(parent *os.File, name string) (*os.File, error) {
	if parts, err := managedComponents(name, false); err != nil || len(parts) != 1 {
		return nil, errors.New("invalid managed child component")
	}
	fd, err := syscall.Openat(int(parent.Fd()), name, managedDirFlags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "managed-directory"), nil
}

func managedMountMatches(root, parent, enrolled managedIdentity, expected uint64) bool {
	return expected != 0 && enrolled.mountID == expected && enrolled.mountID != parent.mountID && enrolled.mountID != root.mountID && enrolled.dev != root.dev
}

func managedFlagsOK(flags uint64) bool {
	// Linux statfs flags: ST_RDONLY=1, ST_NOSUID=2, ST_NODEV=4, ST_NOEXEC=8.
	return flags&1 == 0 && flags&14 == 14
}

func managedPrivateMatches(enrolled, id managedIdentity, st syscall.Stat_t, uid uint32) bool {
	return id.mountID == enrolled.mountID && id.dev == enrolled.dev && st.Uid == uid && st.Mode&07777 == 0700 && st.Mode&syscall.S_IFMT == syscall.S_IFDIR
}

func observeManagedDestination(mount, relative string, expectedMountID uint64) (*os.File, managedIdentity, error) {
	var zero managedIdentity
	mp, err := managedComponents(mount, true)
	if err != nil {
		return nil, zero, err
	}
	rp, err := managedComponents(relative, false)
	if err != nil {
		return nil, zero, err
	}
	if expectedMountID == 0 {
		return nil, zero, errors.New("expected managed mount ID required")
	}
	fd, err := syscall.Open("/", managedDirFlags, 0)
	if err != nil {
		return nil, zero, err
	}
	current := os.NewFile(uintptr(fd), "managed-root")
	defer func() {
		if current != nil {
			current.Close()
		}
	}()
	root, _, err := managedStat(current)
	if err != nil {
		return nil, zero, err
	}
	var parent managedIdentity
	for _, part := range mp {
		parent, _, err = managedStat(current)
		if err != nil {
			return nil, zero, err
		}
		next, e := managedChild(current, part)
		if e != nil {
			return nil, zero, e
		}
		current.Close()
		current = next
	}
	enrolled, _, err := managedStat(current)
	if err != nil {
		return nil, zero, err
	}
	if !managedMountMatches(root, parent, enrolled, expectedMountID) {
		return nil, zero, errors.New("managed mount identity refused")
	}
	var fs syscall.Statfs_t
	if err = syscall.Fstatfs(int(current.Fd()), &fs); err != nil {
		return nil, zero, err
	}
	if !managedFlagsOK(uint64(fs.Flags)) {
		return nil, zero, errors.New("managed mount protection flags refused")
	}
	for _, part := range rp {
		next, e := managedChild(current, part)
		if e != nil {
			return nil, zero, e
		}
		current.Close()
		current = next
		id, st, e := managedStat(current)
		if e != nil {
			return nil, zero, e
		}
		if !managedPrivateMatches(enrolled, id, st, uint32(os.Geteuid())) {
			return nil, zero, errors.New("managed private directory refused")
		}
	}
	id, _, err := managedStat(current)
	if err != nil {
		return nil, zero, err
	}
	result := current
	current = nil
	return result, id, nil
}

func openManagedDestination(mount, relative string, expectedMountID uint64) (*managedDestination, error) {
	fd, id, err := observeManagedDestination(mount, relative, expectedMountID)
	if err != nil {
		return nil, err
	}
	d := &managedDestination{mount: mount, relative: relative, mountID: expectedMountID, dir: fd, identity: id}
	if err = d.check(); err != nil {
		d.close()
		return nil, err
	}
	return d, nil
}

// check rejects observed identity changes; it is not a guarantee against a
// later unmount or a malicious process with the same OS identity.
func (d *managedDestination) check() error {
	if d == nil || d.dir == nil {
		return errors.New("managed destination closed")
	}
	held, st, err := managedStat(d.dir)
	if err != nil {
		return err
	}
	if held != d.identity || !managedPrivateMatches(d.identity, held, st, uint32(os.Geteuid())) {
		return errors.New("held managed directory changed")
	}
	other, id, err := observeManagedDestination(d.mount, d.relative, d.mountID)
	if err != nil {
		return err
	}
	defer other.Close()
	if id != held {
		return errors.New("managed destination changed")
	}
	return nil
}
func (d *managedDestination) close() {
	if d != nil && d.dir != nil {
		d.dir.Close()
		d.dir = nil
	}
}

// managedCapacity is a conservative snapshot, not a reservation. Caller must
// account for ALL staging and assembled bytes and coordinate concurrent writers.
func managedCapacity(total, available, requested, reservePercent uint64) bool {
	if total == 0 || available > total || requested == 0 || reservePercent > 100 {
		return false
	}
	// ceil(total*reservePercent/100), without overflowing uint64.
	reserve := (total/100)*reservePercent + ((total%100)*reservePercent+99)/100
	return available >= reserve && requested <= available-reserve
}
