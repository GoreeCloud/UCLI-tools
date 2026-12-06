package main

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type progressKey struct{}
type transferProgress struct {
	total, staged, wire atomic.Int64
}

func progressFor(ctx context.Context) *transferProgress {
	p, _ := ctx.Value(progressKey{}).(*transferProgress)
	return p
}
func setTotal(ctx context.Context, n int64) {
	if p := progressFor(ctx); p != nil {
		p.total.Store(n)
	}
}
func addStaged(ctx context.Context, n int64) {
	if p := progressFor(ctx); p != nil {
		p.staged.Add(n)
	}
}
func resetStaged(ctx context.Context) {
	if p := progressFor(ctx); p != nil {
		p.staged.Store(0)
	}
}

type meteredReader struct {
	ctx    context.Context
	r      io.Reader
	stream bool
}

func (r meteredReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if p := progressFor(r.ctx); p != nil {
		p.wire.Add(int64(n))
		if r.stream {
			p.staged.Add(int64(n))
		}
	}
	return n, err
}
func progressLine(id int, p *transferProgress, rate float64) string {
	done, total := p.staged.Load(), p.total.Load()
	if total <= 0 {
		return fmt.Sprintf("[%d] %d bytes received | %.1f KiB/s | ETA unknown", id, done, rate/1024)
	}
	percent := min(100, float64(done)*100/float64(total))
	eta := "unknown"
	if rate > 0 && done < total {
		seconds := float64(total-done) / rate
		if seconds < 86400*365 {
			eta = (time.Duration(seconds) * time.Second).String()
		}
	}
	if done >= total {
		eta = "verifying"
	}
	return fmt.Sprintf("[%d] %.1f%% | %d/%d bytes | %.1f KiB/s | ETA %s", id, percent, done, total, rate/1024, eta)
}
func observe(ctx context.Context, enabled bool, id int, w io.Writer, mu *sync.Mutex) (context.Context, func()) {
	if !enabled {
		return ctx, func() {}
	}
	p := &transferProgress{}
	p.total.Store(-1)
	ctx = context.WithValue(ctx, progressKey{}, p)
	done, joined := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(joined)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		last, at := int64(0), time.Now()
		report := func() {
			now := time.Now()
			wire := p.wire.Load()
			rate := float64(wire-last) / max(now.Sub(at).Seconds(), 0.001)
			last, at = wire, now
			mu.Lock()
			fmt.Fprintln(w, progressLine(id, p, rate))
			mu.Unlock()
		}
		for {
			select {
			case <-ticker.C:
				report()
			case <-done:
				report()
				return
			}
		}
	}()
	return ctx, func() { close(done); <-joined }
}
