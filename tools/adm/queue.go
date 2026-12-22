package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type queueItem struct {
	ID       int    `json:"id"`
	URL      string `json:"url"`
	Output   string `json:"output"`
	Expected string `json:"expected,omitempty"`
	Priority int    `json:"priority"`
	State    string `json:"state"`
	SHA256   string `json:"sha256,omitempty"`
}
type queueData struct {
	Schema int         `json:"schema"`
	Next   int         `json:"next"`
	Items  []queueItem `json:"items"`
}

const queueMaxBytes = 16 << 20
const queueMaxTokens = 262144 // accommodates 10,000 full schema-1 records

func queueRead(dir string) (queueData, error) {
	q := queueData{Schema: 1, Next: 1, Items: []queueItem{}}
	p := filepath.Join(dir, "queue.json")
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return q, nil
	}
	if err != nil {
		return q, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > queueMaxBytes {
		return q, errors.New("unsafe queue file")
	}
	f, err := os.Open(p)
	if err != nil {
		return q, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, queueMaxBytes+1))
	if err != nil || len(b) > queueMaxBytes {
		return q, errors.New("invalid queue data size")
	}
	if len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' ||
		validateJSONTreeLimits(b, queueMaxBytes, queueMaxTokens) != nil {
		return q, errors.New("invalid or ambiguous queue data")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&q); err != nil {
		return q, errors.New("invalid queue data")
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return q, errors.New("trailing queue data")
	}
	if q.Schema != 1 || q.Next < 1 || len(q.Items) > 10000 {
		return q, errors.New("invalid queue schema")
	}
	seen := map[int]bool{}
	outputs := map[string]bool{}
	for _, j := range q.Items {
		u, err := validateURL(j.URL, false)
		if err != nil || u.RawQuery != "" || u.ForceQuery || len(j.URL) > 4096 || j.ID < 1 || j.ID >= q.Next || seen[j.ID] || outputs[j.Output] || !filepath.IsAbs(j.Output) || j.Priority < 0 || j.Priority > 9 {
			return q, errors.New("invalid queue item")
		}
		switch j.State {
		case "pending", "paused", "running", "failed", "uncertain", "complete":
		default:
			return q, errors.New("invalid queue state")
		}
		if !queueOutputOK(dir, j.Output) {
			return q, errors.New("unsafe queue output")
		}
		seen[j.ID] = true
		outputs[j.Output] = true
	}
	return q, nil
}
func queueSave(dir string, q queueData) error {
	b, err := json.MarshalIndent(q, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > queueMaxBytes {
		return errors.New("queue metadata exceeds limit")
	}
	return atomicFile(dir, "queue.json", func(f *os.File) error { _, err := f.Write(b); return err })
}
func queueOutputOK(dir, out string) bool {
	rel, err := filepath.Rel(dir, out)
	if err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
		return false
	}
	if filepath.Clean(out) != out {
		return false
	}
	for _, p := range []string{out, out + ".gcadm"} {
		rel, err := filepath.Rel(p, dir)
		if err != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))) {
			return false
		}
	}
	return !strings.HasSuffix(out, ".gcadm") && !strings.HasSuffix(out, ".gcmirrors") && filepath.Base(out) != "." && filepath.Base(out) != "/"
}
func queueHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: gc-adm queue --state PRIVATE_DIR add --out FILE [--priority 0-9] [--sha256 HEX] HTTPS_URL")
	fmt.Fprintln(w, "       gc-adm queue --state PRIVATE_DIR list | pause ID | resume ID | remove ID")
	fmt.Fprintln(w, "       gc-adm queue --state PRIVATE_DIR run [--jobs N] [--threads N] [--max-mib N] [--progress]")
	fmt.Fprintln(w, "Queue URLs are persisted locally; query-bearing URLs are refused. Stop a running queue with Ctrl-C.")
}
func runQueue(ctx context.Context, args []string, out, logs io.Writer) int {
	fs := flag.NewFlagSet("queue", flag.ContinueOnError)
	fs.SetOutput(logs)
	state := fs.String("state", "", "private queue directory (parent must exist)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			queueHelp(out)
			return 0
		}
		return 2
	}
	a := fs.Args()
	if len(a) == 0 || *state == "" {
		queueHelp(logs)
		return 2
	}
	dir, err := filepath.Abs(*state)
	if err != nil {
		return 2
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(dir))
	if err != nil {
		fmt.Fprintln(logs, "Queue parent must exist")
		return 2
	}
	dir = filepath.Join(parent, filepath.Base(dir))
	lock, err := safeWork(dir)
	if err != nil {
		fmt.Fprintln(logs, "Queue unavailable or locked")
		return 1
	}
	defer lock.Close()
	q, err := queueRead(dir)
	if err != nil {
		fmt.Fprintln(logs, "Cannot read queue:", err)
		return 1
	}
	save := func() int {
		if err := queueSave(dir, q); err != nil {
			fmt.Fprintln(logs, "Queue save failed:", err)
			return 1
		}
		return 0
	}
	switch a[0] {
	case "add":
		f := flag.NewFlagSet("queue add", flag.ContinueOnError)
		f.SetOutput(logs)
		dest := f.String("out", "", "destination file")
		pri := f.Int("priority", 5, "priority (0-9, higher first)")
		sha := f.String("sha256", "", "expected SHA-256")
		if err := f.Parse(a[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if f.NArg() != 1 || *dest == "" || *pri < 0 || *pri > 9 || len(q.Items) >= 10000 || q.Next == int(^uint(0)>>1) {
			return 2
		}
		raw := f.Arg(0)
		u, err := validateURL(raw, false)
		if err != nil || u.RawQuery != "" || u.ForceQuery || len(raw) > 4096 {
			fmt.Fprintln(logs, "Queue requires HTTPS URL without query or credentials")
			return 2
		}
		if *sha != "" {
			if _, err := newEngine(options{Threads: 1, Chunk: 1 << 20, Timeout: time.Second, Expected: *sha}); err != nil {
				fmt.Fprintln(logs, err)
				return 2
			}
		}
		target, err := filepath.Abs(*dest)
		if err != nil {
			return 2
		}
		p, err := filepath.EvalSymlinks(filepath.Dir(target))
		if err != nil {
			return 2
		}
		target = filepath.Join(p, filepath.Base(target))
		if !queueOutputOK(dir, target) {
			fmt.Fprintln(logs, "Unsafe queue destination")
			return 2
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			fmt.Fprintln(logs, "Destination exists or cannot be inspected")
			return 2
		}
		for _, j := range q.Items {
			if j.Output == target {
				fmt.Fprintln(logs, "Destination already queued")
				return 2
			}
		}
		id := q.Next
		q.Next++
		q.Items = append(q.Items, queueItem{ID: id, URL: raw, Output: target, Priority: *pri, Expected: *sha, State: "pending"})
		if n := save(); n != 0 {
			return n
		}
		fmt.Fprintln(out, id)
		return 0
	case "list":
		if len(a) != 1 {
			return 2
		}
		// Do not print URLs or paths, which may contain sensitive data.
		for _, j := range q.Items {
			fmt.Fprintf(out, "%d\t%s\tpriority=%d\n", j.ID, j.State, j.Priority)
		}
		return 0
	case "pause", "resume", "remove":
		if len(a) != 2 {
			return 2
		}
		id, err := strconv.Atoi(a[1])
		if err != nil {
			return 2
		}
		for i, j := range q.Items {
			if j.ID == id {
				switch a[0] {
				case "pause":
					if j.State != "pending" && j.State != "failed" {
						return 2
					}
					q.Items[i].State = "paused"
				case "resume":
					if j.State != "paused" && j.State != "failed" && j.State != "uncertain" && j.State != "running" {
						return 2
					}
					if _, err := os.Lstat(j.Output); !os.IsNotExist(err) {
						fmt.Fprintln(logs, "Inspect existing output before resuming")
						return 2
					}
					q.Items[i].State = "pending"
				case "remove":
					q.Items = append(q.Items[:i], q.Items[i+1:]...)
				}
				return save()
			}
		}
		return 2
	case "run":
		f := flag.NewFlagSet("queue run", flag.ContinueOnError)
		f.SetOutput(logs)
		jobs := f.Int("jobs", 2, "simultaneous files (1-16)")
		threads := f.Int("threads", 8, "range workers (1-32)")
		budget := f.String("budget-dir", "", "existing private shared disk budget directory")
		maxMiB := f.Int64("max-mib", 0, "maximum file MiB (0 unlimited)")
		progress := f.Bool("progress", false, "print live progress")
		if err := f.Parse(a[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if f.NArg() != 0 || *jobs < 1 || *jobs > 16 || *threads < 1 || *threads > 32 || *jobs**threads > 128 || *maxMiB < 0 || *maxMiB > 1<<40 {
			return 2
		}
		budgetPath := ""
		if *budget != "" {
			if *maxMiB < 1 || *maxMiB > 65536 {
				return 2
			}
			budgetPath, err = filepath.Abs(*budget)
			if err != nil {
				return 2
			}
		}
		if budgetPath != "" && (budgetPath == dir || withinRoot(dir, budgetPath) || withinRoot(budgetPath, dir)) {
			fmt.Fprintln(logs, "Budget directory overlaps queue state")
			return 2
		}
		factory := func(o options) (*engine, error) { o.BudgetDir = budgetPath; return newEngine(o) }
		return executeQueue(ctx, dir, &q, *jobs, *threads, *maxMiB<<20, *progress, out, logs, factory)
	default:
		queueHelp(logs)
		return 2
	}
}
func executeQueue(ctx context.Context, dir string, q *queueData, jobs, threads int, maxBytes int64, show bool, out, logs io.Writer, makeEngine func(options) (*engine, error)) int {
	return executeQueueWithSave(ctx, dir, q, jobs, threads, maxBytes, show, out, logs, makeEngine, queueSave)
}

// Keep the persistence boundary explicit so failure paths can be qualified
// without modifying live queues or relying on filesystem fault injection.
func executeQueueWithSave(ctx context.Context, dir string, q *queueData, jobs, threads int, maxBytes int64, show bool, out, logs io.Writer, makeEngine func(options) (*engine, error), save func(string, queueData) error) int {
	var mu, logMu sync.Mutex
	// Recover interrupted state conservatively; existence alone is never proof of success.
	for i := range q.Items {
		if q.Items[i].State == "running" {
			if _, err := os.Lstat(q.Items[i].Output); os.IsNotExist(err) {
				q.Items[i].State = "pending"
			} else {
				q.Items[i].State = "uncertain"
			}
		}
	}
	if err := save(dir, *q); err != nil {
		fmt.Fprintln(logs, "Queue persistence failed; inspect state before retry")
		return 1
	}
	var indices []int
	for i, j := range q.Items {
		if j.State == "pending" {
			indices = append(indices, i)
		}
	}
	sort.SliceStable(indices, func(i, j int) bool { return q.Items[indices[i]].Priority > q.Items[indices[j]].Priority })
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan int)
	var wg sync.WaitGroup
	failed := false
	persistFailed := false
	for w := 0; w < min(jobs, len(indices)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				mu.Lock()
				if ctx.Err() != nil {
					mu.Unlock()
					return
				}
				previous := q.Items[i]
				q.Items[i].State = "running"
				q.Items[i].SHA256 = ""
				j := q.Items[i]
				if err := save(dir, *q); err != nil {
					q.Items[i] = previous
					persistFailed = true
					cancel()
					mu.Unlock()
					return
				}
				mu.Unlock()
				e, err := makeEngine(options{Threads: threads, Retries: 3, Chunk: 8 << 20, Timeout: 30 * time.Minute, Expected: j.Expected, MaxBytes: maxBytes})
				sum := ""
				if err == nil {
					parent, checkErr := filepath.EvalSymlinks(filepath.Dir(j.Output))
					if checkErr != nil || parent != filepath.Dir(j.Output) {
						err = errors.New("destination parent changed since queue enrollment")
					}
				}
				if err == nil {
					jc, finish := observe(ctx, show, j.ID, logs, &logMu)
					sum, err = e.download(jc, j.URL, j.Output)
					finish()
				}
				if e != nil {
					e.client.CloseIdleConnections()
				}
				mu.Lock()
				// A prior save may have failed before or after publication.
				// Never attempt another queue write, or claim a terminal state,
				// until the owner reconciles the persisted state and output.
				if persistFailed {
					fmt.Fprintf(out, "%d\tpersistence-uncertain\n", j.ID)
					mu.Unlock()
					return
				}
				if err == nil {
					q.Items[i].State = "complete"
					q.Items[i].SHA256 = sum
				} else {
					failed = true
					if _, statErr := os.Lstat(j.Output); !os.IsNotExist(statErr) {
						q.Items[i].State = "uncertain"
					} else if ctx.Err() != nil {
						q.Items[i].State = "pending"
					} else {
						q.Items[i].State = "failed"
					}
				}
				if err := save(dir, *q); err != nil {
					q.Items[i] = j
					persistFailed = true
					cancel()
					fmt.Fprintf(out, "%d\tpersistence-uncertain\n", j.ID)
					mu.Unlock()
					return
				}
				fmt.Fprintf(out, "%d\t%s\n", j.ID, q.Items[i].State)
				mu.Unlock()
			}
		}()
	}
send:
	for _, i := range indices {
		select {
		case ch <- i:
		case <-ctx.Done():
			break send
		}
	}
	close(ch)
	wg.Wait()
	if persistFailed {
		fmt.Fprintln(logs, "Queue persistence failed; inspect state before retry")
		return 1
	}
	if ctx.Err() != nil {
		return 130
	}
	for _, j := range q.Items {
		if j.State == "failed" || j.State == "uncertain" {
			failed = true
		}
	}
	if failed {
		return 1
	}
	return 0
}
