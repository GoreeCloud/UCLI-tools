package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Session scope is pinned by the owner at launch, not supplied by callers.
// The queue's exclusive lock is held by the caller for the entire lifetime.
type scopedSession struct {
	mu            sync.Mutex
	dir, root     string
	q             queueData
	allowed       map[int]bool
	writable      bool
	jobs, threads int
	capBytes      int64
	active        map[int]*activeJob
	reserved      map[uint64]int64
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	failed        bool
	factory       func(options) (*engine, error)
}
type activeJob struct {
	cancel   context.CancelFunc
	stopping bool
	device   uint64
	reserve  int64
	progress *transferProgress
}
type scopedView struct {
	ID       int    `json:"id"`
	State    string `json:"state"`
	Priority int    `json:"priority"`
	Received int64  `json:"received_bytes,omitempty"`
	Total    int64  `json:"total_bytes,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

func withinRoot(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != "." && rel != ".." && !filepath.IsAbs(rel) && len(rel) > 0 && (len(rel) < 3 || rel[:3] != ".."+string(os.PathSeparator))
}
func newScoped(ctx context.Context, dir, root string, q queueData, ids []int, write bool, jobs, threads int, capBytes int64, factory func(options) (*engine, error)) (*scopedSession, error) {
	if len(ids) == 0 || len(ids) > 128 || jobs < 1 || jobs > 8 || threads < 1 || threads > 32 || jobs*threads > 128 || capBytes < 1<<20 || capBytes > 64<<30 {
		return nil, errors.New("invalid scope or limits")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, errors.New("explicit non-root destination required")
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || canonical != root {
		return nil, errors.New("destination root must be canonical")
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return nil, errors.New("destination root unavailable")
	}
	allowed := map[int]bool{}
	for _, id := range ids {
		if id < 1 || allowed[id] {
			return nil, errors.New("invalid or duplicate allowed job")
		}
		found := false
		for _, j := range q.Items {
			if j.ID == id {
				found = true
				if !withinRoot(root, j.Output) || !withinRoot(root, j.Output+".gcadm") {
					return nil, errors.New("job destination outside launch scope")
				}
				if write && j.Expected == "" {
					return nil, errors.New("write scope requires a trusted expected SHA-256 for every allowed job")
				}
				if j.Expected != "" {
					if _, err := newEngine(options{Threads: 1, Chunk: 1 << 20, Timeout: time.Second, Expected: j.Expected}); err != nil {
						return nil, errors.New("invalid expected digest")
					}
				}
			}
		}
		if !found {
			return nil, errors.New("allowed job not enrolled")
		}
		allowed[id] = true
	}
	ctx, cancel := context.WithCancel(ctx)
	return &scopedSession{dir: dir, root: root, q: q, allowed: allowed, writable: write, jobs: jobs, threads: threads, capBytes: capBytes, active: map[int]*activeJob{}, reserved: map[uint64]int64{}, ctx: ctx, cancel: cancel, factory: factory}, nil
}
func (s *scopedSession) viewLocked(i int) scopedView {
	j := s.q.Items[i]
	v := scopedView{ID: j.ID, State: j.State, Priority: j.Priority, SHA256: j.SHA256}
	if a := s.active[j.ID]; a != nil {
		if a.stopping {
			v.State = "stopping"
		}
		v.Received = a.progress.staged.Load()
		v.Total = a.progress.total.Load()
	}
	if j.State == "running" && s.active[j.ID] == nil {
		v.State = "recovery-required"
	}
	return v
}
func (s *scopedSession) list() []scopedView {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := []scopedView{}
	for i, j := range s.q.Items {
		if s.allowed[j.ID] {
			v = append(v, s.viewLocked(i))
		}
	}
	return v
}
func (s *scopedSession) lookup(id int) int {
	if !s.allowed[id] {
		return -1
	}
	for i, j := range s.q.Items {
		if j.ID == id {
			return i
		}
	}
	return -1
}
func (s *scopedSession) saveLocked() error {
	if err := queueSave(s.dir, s.q); err != nil {
		s.failed = true
		s.cancel()
		return errors.New("queue persistence failed; stop and inspect locally")
	}
	return nil
}
func (s *scopedSession) start(id int) (scopedView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.lookup(id)
	if !s.writable || i < 0 || s.failed || s.ctx.Err() != nil {
		return scopedView{}, errors.New("operation denied")
	}
	j := s.q.Items[i]
	if s.active[id] != nil || len(s.active) >= s.jobs {
		return scopedView{}, errors.New("job already active or session concurrency limit reached")
	}
	switch j.State {
	case "pending", "paused", "failed":
	default:
		return scopedView{}, errors.New("job state requires local review")
	}
	parent := filepath.Dir(j.Output)
	actual, err := filepath.EvalSymlinks(parent)
	if err != nil || actual != parent || !withinRoot(s.root, j.Output) {
		return scopedView{}, errors.New("destination parent changed or outside scope")
	}
	if _, err := os.Lstat(j.Output); !os.IsNotExist(err) {
		return scopedView{}, errors.New("destination exists or cannot be inspected")
	}
	st, err := os.Stat(parent)
	if err != nil || !st.IsDir() {
		return scopedView{}, errors.New("destination parent unavailable")
	}
	dev := uint64(st.Sys().(*syscall.Stat_t).Dev)
	// Conservative session-only reservation: maximum payload + assembly + metadata.
	// This is admission, not a filesystem-wide physical allocation.
	need := 2*s.capBytes + (1 << 20)
	if err := checkSpace(parent, need+s.reserved[dev]); err != nil {
		return scopedView{}, errors.New("session disk budget unavailable")
	}
	e, err := s.factory(options{Threads: s.threads, Retries: 3, Chunk: 8 << 20, Timeout: 30 * time.Minute, Expected: j.Expected, MaxBytes: s.capBytes, SameOrigin: true})
	if err != nil {
		return scopedView{}, errors.New("transfer initialization failed")
	}
	s.q.Items[i].State = "running"
	s.q.Items[i].SHA256 = ""
	if err := s.saveLocked(); err != nil {
		e.client.CloseIdleConnections()
		return scopedView{}, err
	}
	jc, cancel := context.WithCancel(s.ctx)
	p := &transferProgress{}
	p.total.Store(-1)
	jc = context.WithValue(jc, progressKey{}, p)
	a := &activeJob{cancel: cancel, device: dev, reserve: need, progress: p}
	s.active[id] = a
	s.reserved[dev] += need
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		defer e.client.CloseIdleConnections()
		sum, err := e.download(jc, j.URL, j.Output)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case err == nil:
			s.q.Items[i].State = "complete"
			s.q.Items[i].SHA256 = sum
		default:
			if _, se := os.Lstat(j.Output); !os.IsNotExist(se) {
				s.q.Items[i].State = "uncertain"
			} else if a.stopping || jc.Err() != nil {
				s.q.Items[i].State = "paused"
			} else {
				s.q.Items[i].State = "failed"
			}
		}
		delete(s.active, id)
		s.reserved[dev] -= need
		_ = s.saveLocked()
	}()
	return s.viewLocked(i), nil
}
func (s *scopedSession) pause(id int) (scopedView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.lookup(id)
	if !s.writable || i < 0 || s.failed || s.ctx.Err() != nil {
		return scopedView{}, errors.New("operation denied")
	}
	a := s.active[id]
	if a == nil {
		return scopedView{}, errors.New("job is not active")
	}
	a.stopping = true
	a.cancel()
	return s.viewLocked(i), nil
}
func (s *scopedSession) close() error {
	s.cancel()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return fmt.Errorf("queue persistence failed")
	}
	return nil
}
