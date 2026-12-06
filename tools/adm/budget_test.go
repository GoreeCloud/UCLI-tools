package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func budgetFixture(t *testing.T) (string, string) {
	t.Helper()
	d := t.TempDir()
	b := filepath.Join(d, "budget")
	if err := os.Mkdir(b, 0700); err != nil {
		t.Fatal(err)
	}
	return b, filepath.Join(d, "download.gcadm")
}
func TestBudgetAdmissionAndRelease(t *testing.T) {
	b, d := budgetFixture(t)
	const capBytes = 1 << 20
	const need = 3 << 20
	check := func(_ string, n int64) error {
		if n > need {
			return errors.New("fixture full")
		}
		return nil
	}
	first, err := reserveDiskWithCheck(context.Background(), b, d, capBytes, check)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := reserveDiskWithCheck(context.Background(), b, d+"2", capBytes, check); err == nil {
		other.Close()
		t.Fatal("overcommit admitted")
	}
	first.Close()
	next, err := reserveDiskWithCheck(context.Background(), b, d+"2", capBytes, check)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}
func TestBudgetCrossProcessHelper(t *testing.T) {
	b := os.Getenv("GCADM_TEST_BUDGET")
	if b == "" {
		return
	}
	d := os.Getenv("GCADM_TEST_DEST")
	lease, err := reserveDiskWithCheck(context.Background(), b, d, 1<<20, func(string, int64) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	fmt.Println("LEASE_HELD")
	_, _ = io.Copy(io.Discard, os.Stdin)
}
func TestBudgetCrossProcessCrashRecovery(t *testing.T) {
	b, d := budgetFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBudgetCrossProcessHelper$")
	cmd.Env = append(os.Environ(), "GCADM_TEST_BUDGET="+b, "GCADM_TEST_DEST="+d)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "LEASE_HELD" {
		t.Fatal(line, err)
	}
	check := func(_ string, n int64) error {
		if n > 3<<20 {
			return errors.New("fixture full")
		}
		return nil
	}
	if l, err := reserveDiskWithCheck(ctx, b, d+"2", 1<<20, check); err == nil {
		l.Close()
		t.Fatal("live external lease ignored")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	l, err := reserveDiskWithCheck(ctx, b, d+"2", 1<<20, check)
	if err != nil {
		t.Fatal("crash lease not reclaimed", err)
	}
	l.Close()
}
func TestBudgetRejectsUnsafeDirectory(t *testing.T) {
	b, d := budgetFixture(t)
	check := func(string, int64) error { return nil }
	for _, bad := range []string{b + "/missing", filepath.Dir(b), b + "/../budget"} {
		if l, err := reserveDiskWithCheck(context.Background(), bad, d, 1<<20, check); err == nil {
			l.Close()
			t.Fatal("unsafe dir accepted", bad)
		}
	}
	p := filepath.Join(b, "important.txt")
	if err := os.WriteFile(p, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if l, err := reserveDiskWithCheck(context.Background(), b, d, 1<<20, check); err == nil {
		l.Close()
		t.Fatal("unmarked occupied directory accepted")
	}
	got, _ := os.ReadFile(p)
	if string(got) != "keep" {
		t.Fatal("unrelated file changed")
	}
}
func TestBudgetBadActiveRecordFailsClosed(t *testing.T) {
	b, d := budgetFixture(t)
	check := func(string, int64) error { return nil }
	l, err := reserveDiskWithCheck(context.Background(), b, d, 1<<20, check)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if other, err := reserveDiskWithCheck(context.Background(), b, d+"2", 1<<20, check); err == nil {
		other.Close()
		t.Fatal("corrupt active lease ignored")
	}
}
func TestBudgetRequiresBoundedEngine(t *testing.T) {
	b, _ := budgetFixture(t)
	o := testOptions()
	o.BudgetDir = b
	if _, err := newEngine(o); err == nil {
		t.Fatal("unbounded budget allowed")
	}
	o.MaxBytes = 1 << 20
	if _, err := newEngine(o); err != nil {
		t.Fatal(err)
	}
}

func TestBudgetRejectsOverLimitBeforeCleanup(t *testing.T) {
	b, d := budgetFixture(t)
	if err := os.WriteFile(filepath.Join(b, budgetMarker), []byte(budgetText), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4096; i++ {
		if err := os.WriteFile(filepath.Join(b, fmt.Sprintf("lease-%d", i)), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(string, int64) error { t.Fatal("space check reached"); return nil }
	l, err := reserveDiskWithCheck(context.Background(), b, d, 1<<20, check)
	if l != nil {
		l.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "record limit") {
		t.Fatal("oversized directory admitted", err)
	}
	entries, err := os.ReadDir(b)
	if err != nil || len(entries) != 4097 {
		t.Fatal("unexpected mutation", len(entries), err)
	}
}
