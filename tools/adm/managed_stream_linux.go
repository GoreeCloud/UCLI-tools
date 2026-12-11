//go:build linux && !android

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// managedPublish is an internal bounded stream primitive. The caller must
// serialize the transaction, supply independent integrity metadata and admit
// capacity for staging. It never removes retained files, including failures.
// A successful link is not reverted on a later sync or verification error.
func (d *managedDestination) publish(ctx context.Context, stage, output string, source io.Reader, size int64, digest string) error {
	if d == nil || d.dir == nil {
		return errors.New("managed destination closed")
	}
	return managedPublish(ctx, d.dir, d.check, stage, output, source, size, digest)
}

const managedStreamMax = 256 << 20

func managedFile(parent *os.File, name string, flags int) (*os.File, error) {
	parts, e := managedComponents(name, false)
	if e != nil || len(parts) != 1 {
		return nil, errors.New("invalid managed file name")
	}
	fd, e := syscall.Openat(int(parent.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "managed-file"), nil
}

func managedFileInfo(f *os.File, expected managedIdentity, size int64, links uint64) (managedIdentity, syscall.Stat_t, error) {
	id, st, e := managedStat(f)
	if e != nil {
		return id, st, e
	}
	if id.dev != expected.dev || id.mountID != expected.mountID || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Size != size || uint64(st.Nlink) != links {
		return id, st, errors.New("managed file metadata refused")
	}
	return id, st, nil
}

type managedContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r managedContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

func managedDigest(f *os.File, ctx context.Context, size int64, want string) error {
	if _, e := f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	hash := sha256.New()
	n, e := io.Copy(hash, io.LimitReader(managedContextReader{ctx, f}, size+1))
	if e != nil {
		return e
	}
	if n != size || hex.EncodeToString(hash.Sum(nil)) != want {
		return errors.New("managed content mismatch")
	}
	return ctx.Err()
}

func managedPublish(ctx context.Context, dir *os.File, check func() error, stage, output string, source io.Reader, size int64, digest string) error {
	for _, name := range []string{stage, output} {
		p, e := managedComponents(name, false)
		if e != nil || len(p) != 1 {
			return errors.New("invalid managed publication name")
		}
	}
	raw, e := hex.DecodeString(digest)
	if e != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != digest || size < 1 || size > managedStreamMax || stage == output || source == nil {
		return errors.New("invalid managed publication metadata")
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = check(); e != nil {
		return e
	}
	parent, _, e := managedStat(dir)
	if e != nil {
		return e
	}
	f, e := managedFile(dir, stage, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL)
	if e != nil {
		return e
	}
	defer f.Close()
	hash := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, hash), io.LimitReader(managedContextReader{ctx, source}, size))
	if e != nil {
		return e
	}
	if n != size {
		return errors.New("managed stream truncated")
	}
	// Read at most one additional byte, without writing it to the stage.
	var extra [1]byte
	nExtra, e := io.ReadFull(managedContextReader{ctx, source}, extra[:])
	if nExtra != 0 || e != io.EOF {
		return errors.New("managed stream exceeds size or did not reach EOF")
	}
	if hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("managed stream checksum mismatch")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	id, before, e := managedFileInfo(f, parent, size, 1)
	if e != nil {
		return e
	}
	if e = managedDigest(f, ctx, size, digest); e != nil {
		return e
	}
	again, after, e := managedFileInfo(f, parent, size, 1)
	if e != nil || id != again || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return errors.New("managed stage changed during verification")
	}
	if e = check(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	// Reopen the name relative to the held directory and compare its identity.
	named, e := managedFile(dir, stage, syscall.O_RDONLY)
	if e != nil {
		return e
	}
	namedID, namedStat, e := managedFileInfo(named, parent, size, 1)
	named.Close()
	if e != nil || namedID != id || namedStat.Mtim != after.Mtim || namedStat.Ctim != after.Ctim {
		return errors.New("managed stage name changed")
	}
	// procfs descriptor paths anchor both names to the held directory. Link
	// is atomic no-replace; never fall back to ordinary rename or copy.
	// Caller must not close/reuse the descriptor concurrently.
	base := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	if e = os.Link(filepath.Join(base, stage), filepath.Join(base, output)); e != nil {
		return fmt.Errorf("managed no-replace link: %w", e)
	}
	// Once linked, any subsequent failure is explicitly uncertain publication.
	fail := func(e error) error { return fmt.Errorf("managed output may exist; retain stage and inspect: %w", e) }
	if e = dir.Sync(); e != nil {
		return fail(e)
	}
	published, e := managedFile(dir, output, syscall.O_RDONLY)
	if e != nil {
		return fail(e)
	}
	defer published.Close()
	pid, pst, e := managedFileInfo(published, parent, size, 2)
	if e != nil || pid != id {
		return fail(errors.New("managed output identity refused"))
	}
	if e = managedDigest(published, ctx, size, digest); e != nil {
		return fail(e)
	}
	pid2, pst2, e := managedFileInfo(published, parent, size, 2)
	if e != nil || pid2 != pid || pst.Mtim != pst2.Mtim || pst.Ctim != pst2.Ctim {
		return fail(errors.New("managed output changed"))
	}
	if e = check(); e != nil {
		return fail(e)
	}
	return nil
}
