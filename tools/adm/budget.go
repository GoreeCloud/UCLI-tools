package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

const budgetMarker = "gcadm-budget-v1"
const budgetText = "GoreeCloud CLI-ADM cooperative disk budget v1\n"

var budgetLeaseName = regexp.MustCompile(`^lease-[0-9]+$`)

type diskLease struct{ f *os.File }

func (l *diskLease) Close() {
	if l != nil && l.f != nil {
		l.f.Close()
	}
}
func lockBudget(ctx context.Context, path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("budget directory must be an explicit canonical path")
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		return nil, errors.New("budget directory must already exist and not be a symlink")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("budget directory unavailable")
	}
	f := os.NewFile(uintptr(fd), "budget-directory")
	st, err := f.Stat()
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("budget directory must be owner-only 0700")
	}
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			f.Close()
			return nil, errors.New("budget directory lock failed")
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}
func openBudgetRecord(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("budget record unavailable")
	}
	f := os.NewFile(uintptr(fd), "budget-record")
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Size() > 256 {
		f.Close()
		return nil, errors.New("unsafe budget record")
	}
	return f, nil
}
func initBudget(dir string, entries []os.DirEntry) error {
	if len(entries) == 0 {
		return atomicFile(dir, budgetMarker, func(f *os.File) error { _, err := f.WriteString(budgetText); return err })
	}
	f, err := openBudgetRecord(filepath.Join(dir, budgetMarker))
	if err != nil {
		return errors.New("unrecognized budget directory")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil || string(b) != budgetText {
		return errors.New("invalid budget marker")
	}
	return nil
}
func reserveDisk(ctx context.Context, dir, destination string, capBytes int64) (*diskLease, error) {
	return reserveDiskWithCheck(ctx, dir, destination, capBytes, checkSpace)
}
func reserveDiskWithCheck(ctx context.Context, dir, destination string, capBytes int64, space func(string, int64) error) (*diskLease, error) {
	if dir == "" {
		return nil, nil
	}
	if capBytes < 1 || capBytes > 64<<30 {
		return nil, errors.New("cooperative budget requires a maximum size of 1 byte to 64 GiB")
	}
	if dir == destination || withinRoot(dir, destination) || withinRoot(destination, dir) {
		return nil, errors.New("budget directory overlaps transfer state")
	}
	lock, err := lockBudget(ctx, dir)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	parent, err := os.Stat(filepath.Dir(destination))
	if err != nil {
		return nil, errors.New("destination parent unavailable")
	}
	st, err := lock.Stat()
	if err != nil || st.Sys().(*syscall.Stat_t).Dev != parent.Sys().(*syscall.Stat_t).Dev {
		return nil, errors.New("budget and transfer must be on the same filesystem")
	}
	// Read at most one entry beyond the admission limit from the locked
	// directory descriptor, rather than allocating for arbitrary entries.
	entries, err := lock.ReadDir(4097)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 4096 {
		return nil, errors.New("budget record limit reached")
	}
	if err := initBudget(dir, entries); err != nil {
		return nil, err
	}
	var active int64
	for _, entry := range entries {
		if entry.Name() == budgetMarker {
			continue
		}
		if !budgetLeaseName.MatchString(entry.Name()) {
			return nil, errors.New("unrecognized budget entry; inspect directory")
		}
		p := filepath.Join(dir, entry.Name())
		f, err := openBudgetRecord(p)
		if err != nil {
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// The owning process has exited or released its lease; no PID guessing.
			err = os.Remove(p)
			f.Close()
			if err != nil {
				return nil, errors.New("expired budget record cleanup failed")
			}
			continue
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			f.Close()
			return nil, errors.New("budget record lock failed")
		}
		b, err := io.ReadAll(io.LimitReader(f, 257))
		f.Close()
		var rec struct {
			Bytes int64 `json:"bytes"`
		}
		if err != nil || len(b) > 256 || decodeStrict(b, &rec) != nil || rec.Bytes < 1 || rec.Bytes > 129<<30 || active > 1<<62-rec.Bytes {
			return nil, errors.New("invalid active disk reservation")
		}
		active += rec.Bytes
	}
	need := 2*capBytes + (1 << 20)
	if err := space(dir, active+need); err != nil {
		return nil, errors.New("cooperative disk budget exhausted")
	}
	f, err := os.CreateTemp(dir, "lease-")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	if err := json.NewEncoder(f).Encode(struct {
		Bytes int64 `json:"bytes"`
	}{need}); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := lock.Sync(); err != nil {
		return nil, err
	}
	ok = true
	return &diskLease{f}, nil
}
