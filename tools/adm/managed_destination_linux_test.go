//go:build linux && !android

package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestManagedMountID(t *testing.T) {
	for _, s := range []string{"", "mnt_id: 0", "mnt_id: +7", "mnt_id: 7 8", "mnt_id: 7\nmnt_id: 7", "mnt_id: 18446744073709551616", strings.Repeat("x", 16385)} {
		if _, err := managedMountID(strings.NewReader(s)); err == nil {
			t.Fatalf("accepted invalid fdinfo (%d bytes)", len(s))
		}
	}
	if id, err := managedMountID(strings.NewReader("pos: 0\nmnt_id:\t123\nino: 8\n")); err != nil || id != 123 {
		t.Fatalf("valid fdinfo: %v %d", err, id)
	}
}
func TestManagedCapacity(t *testing.T) {
	for _, c := range []struct {
		total, avail, need, pct uint64
		want                    bool
	}{{100, 30, 10, 20, true}, {100, 30, 11, 20, false}, {101, 31, 10, 20, true}, {101, 30, 10, 20, false}, {0, 0, 1, 20, false}, {100, 101, 1, 20, false}, {100, 20, 0, 20, false}, {100, 100, 1, 101, false}, {math.MaxUint64, math.MaxUint64, 1, 100, false}, {math.MaxUint64, math.MaxUint64, math.MaxUint64, 0, true}} {
		if managedCapacity(c.total, c.avail, c.need, c.pct) != c.want {
			t.Fatalf("capacity case %+v", c)
		}
	}
}
func TestManagedComponents(t *testing.T) {
	for _, s := range []string{"", ".", "..", "a/../b", "a//b", "a/", "/a", "a\x00b"} {
		if _, err := managedComponents(s, false); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	for _, s := range []string{"/", "a", "/a/../b", "//a", "/a/"} {
		if _, err := managedComponents(s, true); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
func TestManagedOrdinaryDirectoryRefused(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "private")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := managedStat(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if d, err := openManagedDestination(root, "private", id.mountID); err == nil {
		d.close()
		t.Fatal("ordinary directory admitted")
	}
}
func TestManagedMountedFixture(t *testing.T) {
	// Synthetic tmpfs only. No mount operations, privileges or live data.
	const mount = "/dev/shm"
	f, err := os.Open(mount)
	if err != nil {
		t.Skip("synthetic tmpfs unavailable")
	}
	id, _, err := managedStat(f)
	var fs syscall.Statfs_t
	fsErr := syscall.Fstatfs(int(f.Fd()), &fs)
	f.Close()
	if err != nil || fsErr != nil {
		t.Fatal(err, fsErr)
	}
	if !managedFlagsOK(uint64(fs.Flags)) {
		t.Skip("synthetic tmpfs lacks required mount protection flags")
	}
	tmp, err := os.MkdirTemp(mount, "adm-managed-fixture-")
	if err != nil {
		t.Skip("synthetic tmpfs not writable")
	}
	defer os.RemoveAll(tmp)
	rel := filepath.Base(tmp)
	p := filepath.Join(tmp, "private")
	if err = os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	// Explicitly distinguish an unavailable/unqualified environment from test success.
	d, err := openManagedDestination(mount, rel+"/private", id.mountID)
	if err != nil {
		t.Fatalf("qualified tmpfs admission failed: %v", err)
	}
	defer d.close()
	if err = d.check(); err != nil {
		t.Fatal(err)
	}
	if x, e := openManagedDestination(mount, rel+"/private", id.mountID+1); e == nil {
		x.close()
		t.Fatal("wrong mount admitted")
	}
	if err = os.Symlink("private", filepath.Join(tmp, "alias")); err != nil {
		t.Fatal(err)
	}
	if x, e := openManagedDestination(mount, rel+"/alias", id.mountID); e == nil {
		x.close()
		t.Fatal("symlink admitted")
	}
	if err = os.Chmod(p, 0755); err != nil {
		t.Fatal(err)
	}
	if d.check() == nil {
		t.Fatal("mode change not refused")
	}
	if err = os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(p, p+"-old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if d.check() == nil {
		t.Fatal("replacement not refused")
	}
	d.close()
	if d.check() == nil {
		t.Fatal("closed descriptor accepted")
	}
}

func TestManagedPredicates(t *testing.T) {
	root := managedIdentity{1, 10, 1}
	parent := root
	enrolled := managedIdentity{2, 20, 2}
	if !managedMountMatches(root, parent, enrolled, 2) {
		t.Fatal("valid mount refused")
	}
	for _, v := range []managedIdentity{root, {1, 20, 2}, {2, 20, 1}} {
		if managedMountMatches(root, parent, v, 2) {
			t.Fatal("invalid mount accepted")
		}
	}
	if managedMountMatches(root, enrolled, enrolled, 2) || managedMountMatches(root, parent, enrolled, 0) || managedMountMatches(root, parent, enrolled, 3) {
		t.Fatal("incorrect mount binding accepted")
	}
	if !managedFlagsOK(14) || !managedFlagsOK(14|32) {
		t.Fatal("valid flags refused")
	}
	for _, flags := range []uint64{0, 2, 4, 8, 6, 10, 12, 15} {
		if managedFlagsOK(flags) {
			t.Fatal("unsafe flags accepted")
		}
	}
	st := syscall.Stat_t{Uid: 123, Mode: syscall.S_IFDIR | 0700}
	child := managedIdentity{2, 21, 2}
	if !managedPrivateMatches(enrolled, child, st, 123) {
		t.Fatal("valid private directory refused")
	}
	if managedPrivateMatches(enrolled, child, st, 124) || managedPrivateMatches(enrolled, root, st, 123) {
		t.Fatal("invalid identity accepted")
	}
	st.Mode = syscall.S_IFDIR | 0755
	if managedPrivateMatches(enrolled, child, st, 123) {
		t.Fatal("public directory accepted")
	}
}

func TestManagedDescriptorAnchoring(t *testing.T) {
	parent := t.TempDir()
	p := filepath.Join(parent, "child")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	base, err := os.Open(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	held, err := managedChild(base, "child")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	original, st, err := managedStat(held)
	if err != nil || !managedPrivateMatches(original, original, st, uint32(os.Geteuid())) {
		t.Fatal("invalid original descriptor", err)
	}
	for _, name := range []string{"..", "/", "child/other", "."} {
		if f, e := managedChild(base, name); e == nil {
			f.Close()
			t.Fatal("unsafe child accepted")
		}
	}
	if err = os.Symlink("child", filepath.Join(parent, "alias")); err != nil {
		t.Fatal(err)
	}
	if f, e := managedChild(base, "alias"); e == nil {
		f.Close()
		t.Fatal("symlink accepted")
	}
	if err = os.Rename(p, p+"-old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	replacement, err := managedChild(base, "child")
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	old, _, e := managedStat(held)
	fresh, _, e2 := managedStat(replacement)
	if e != nil || e2 != nil || old != original || fresh == old {
		t.Fatal("descriptor anchoring failed", e, e2)
	}
	if err = os.Chmod(p+"-old", 0755); err != nil {
		t.Fatal(err)
	}
	id, st, err := managedStat(held)
	if err != nil || managedPrivateMatches(original, id, st, uint32(os.Geteuid())) {
		t.Fatal("permission drift not detected")
	}
}
