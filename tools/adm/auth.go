package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
)

// Credentials are admitted only for one explicitly named HTTPS URL. They never
// enter the queue, RPC arguments, recovery metadata, or command-line flags.
type credential struct {
	URL      string `json:"url"`
	Type     string `json:"type"`
	Token    string `json:"token,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func validSecret(s string) bool {
	if len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func (c *credential) validate(raw string) error {
	u, err := validateURL(c.URL, false)
	if err != nil || u.RawQuery != "" || u.ForceQuery || c.URL != raw {
		return errors.New("credential URL must exactly match one query-free HTTPS target")
	}
	switch c.Type {
	case "bearer":
		if !validSecret(c.Token) || strings.ContainsAny(c.Token, " \t") || c.Username != "" || c.Password != "" {
			return errors.New("invalid bearer credential")
		}
	case "basic":
		if !validSecret(c.Username) || strings.Contains(c.Username, ":") || !validSecret(c.Password) || c.Token != "" {
			return errors.New("invalid basic credential")
		}
	default:
		return errors.New("unsupported credential type")
	}
	return nil
}
func readCredential(path, raw string) (*credential, error) {
	// Open without following final symlinks or blocking on device/FIFO paths.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("credential file unavailable")
	}
	f := os.NewFile(uintptr(fd), "credential")
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Size() > 16<<10 {
		return nil, errors.New("credential file must be an owner-only 0600 regular file at most 16 KiB")
	}
	b, err := io.ReadAll(io.LimitReader(f, (16<<10)+1))
	if err != nil || len(b) > 16<<10 {
		return nil, errors.New("credential file read failed")
	}
	defer clear(b)
	var c credential
	if !json.Valid(b) || decodeStrict(b, &c) != nil {
		return nil, errors.New("invalid credential JSON")
	}
	if err := c.validate(raw); err != nil {
		return nil, err
	}
	return &c, nil
}
func (c *credential) apply(req *http.Request) error {
	if req.URL.String() != c.URL || req.URL.Scheme != "https" {
		return errors.New("credential target mismatch")
	}
	switch c.Type {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+c.Token)
	case "basic":
		req.SetBasicAuth(c.Username, c.Password)
	default:
		return errors.New("unsupported credential type")
	}
	return nil
}
