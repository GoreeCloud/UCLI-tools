package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const davNS = "DAV:"
const davBody = `<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/></D:prop></D:propfind>`

type davMulti struct {
	XMLName   xml.Name      `xml:"DAV: multistatus"`
	Responses []davResponse `xml:"DAV: response"`
}
type davResponse struct {
	Hrefs []string      `xml:"DAV: href"`
	Props []davPropstat `xml:"DAV: propstat"`
}
type davPropstat struct {
	Statuses []string   `xml:"DAV: status"`
	Props    []davProps `xml:"DAV: prop"`
}
type davProps struct {
	Types    []davType `xml:"DAV: resourcetype"`
	Sizes    []string  `xml:"DAV: getcontentlength"`
	Modified []string  `xml:"DAV: getlastmodified"`
	ETags    []string  `xml:"DAV: getetag"`
}
type davType struct {
	Collections []struct{} `xml:"DAV: collection"`
}
type davItem struct {
	URL        string `json:"url"`
	Collection bool   `json:"collection"`
	Size       *int64 `json:"size_bytes,omitempty"`
	Modified   string `json:"modified,omitempty"`
	ETag       string `json:"etag,omitempty"`
}

func safeDAVPath(u *url.URL) bool {
	if !utf8.ValidString(u.Path) {
		return false
	}
	escaped := strings.ToLower(u.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") || strings.Contains(escaped, "%25") || strings.ContainsAny(u.Path, "\\\x00") {
		return false
	}
	for _, r := range u.Path {
		if r < 32 || r == 127 {
			return false
		}
	}
	p := strings.TrimSuffix(u.Path, "/")
	if p == "" {
		return u.Path == "/"
	}
	return strings.HasPrefix(p, "/") && path.Clean(p) == p
}
func davRoot(raw string) (*url.URL, error) {
	u, err := validateURL(raw, false)
	if err != nil || u.RawQuery != "" || u.ForceQuery || !strings.HasSuffix(u.Path, "/") || !safeDAVPath(u) {
		return nil, errors.New("WebDAV requires a canonical query-free HTTPS collection URL ending in /")
	}
	return u, nil
}
func directDAVChild(root *url.URL, raw string) (*url.URL, bool, error) {
	if len(raw) > 4096 {
		return nil, false, errors.New("invalid DAV href")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return nil, false, errors.New("invalid DAV href")
	}
	if !u.IsAbs() {
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return nil, false, errors.New("relative DAV href refused")
		}
		if !safeDAVPath(u) {
			return nil, false, errors.New("unsafe DAV href")
		}
		u = root.ResolveReference(u)
	}
	a, e := originKey(root.String())
	b, f := originKey(u.String())
	if e != nil || f != nil || a != b || !safeDAVPath(u) {
		return nil, false, errors.New("cross-origin or unsafe DAV href")
	}
	base := strings.TrimSuffix(root.Path, "/")
	p := strings.TrimSuffix(u.Path, "/")
	if p == base {
		return u, true, nil
	}
	if !strings.HasPrefix(p, base+"/") {
		return nil, false, errors.New("DAV href outside requested collection")
	}
	rest := strings.TrimPrefix(p, base+"/")
	if rest == "" || strings.Contains(rest, "/") {
		return nil, false, errors.New("DAV href exceeds requested depth")
	}
	return u, false, nil
}
func parseDAV(r io.Reader, root *url.URL) ([]davItem, error) {
	var doc davMulti
	if err := boundedXML(r, &doc); err != nil {
		return nil, err
	}
	if len(doc.Responses) == 0 || len(doc.Responses) > 2048 {
		return nil, errors.New("DAV response count outside limits")
	}
	items := []davItem{}
	seen := map[string]bool{}
	for _, res := range doc.Responses {
		if len(res.Hrefs) != 1 {
			return nil, errors.New("DAV response must contain one href")
		}
		u, self, err := directDAVChild(root, res.Hrefs[0])
		if err != nil {
			return nil, err
		}
		key := strings.TrimSuffix(u.Path, "/")
		if seen[key] {
			return nil, errors.New("duplicate DAV resource")
		}
		seen[key] = true
		if self {
			continue
		}
		item := davItem{URL: u.String()}
		typeSeen, sizeSeen, modifiedSeen, etagSeen := false, false, false, false
		for _, ps := range res.Props {
			if len(ps.Statuses) != 1 {
				return nil, errors.New("invalid DAV property status count")
			}
			status := strings.Fields(ps.Statuses[0])
			if len(status) < 2 || !strings.HasPrefix(status[0], "HTTP/") {
				return nil, errors.New("invalid DAV property status")
			}
			code, err := strconv.Atoi(status[1])
			if err != nil || code < 100 || code > 599 {
				return nil, errors.New("invalid DAV property status")
			}
			if code != 200 {
				continue
			}
			if len(ps.Props) != 1 {
				return nil, errors.New("invalid DAV properties")
			}
			p := ps.Props[0]
			if len(p.Types) > 1 || len(p.Sizes) > 1 || len(p.Modified) > 1 || len(p.ETags) > 1 {
				return nil, errors.New("duplicate DAV property")
			}
			if len(p.Types) == 1 {
				if typeSeen {
					return nil, errors.New("duplicate DAV type")
				}
				typeSeen = true
				if len(p.Types[0].Collections) > 1 {
					return nil, errors.New("duplicate DAV collection type")
				}
				item.Collection = len(p.Types[0].Collections) == 1
			}
			if len(p.Sizes) == 1 {
				if sizeSeen {
					return nil, errors.New("duplicate DAV size")
				}
				sizeSeen = true
				n, e := strconv.ParseInt(strings.TrimSpace(p.Sizes[0]), 10, 64)
				if e != nil || n < 0 {
					return nil, errors.New("invalid DAV size")
				}
				item.Size = &n
			}
			if len(p.Modified) == 1 {
				if modifiedSeen {
					return nil, errors.New("duplicate DAV modified time")
				}
				modifiedSeen = true
				stamp, e := http.ParseTime(strings.TrimSpace(p.Modified[0]))
				if e != nil {
					return nil, errors.New("invalid DAV modification time")
				}
				item.Modified = stamp.UTC().Format(time.RFC3339)
			}
			if len(p.ETags) == 1 {
				if etagSeen {
					return nil, errors.New("duplicate DAV ETag")
				}
				etagSeen = true
				tag := strings.TrimSpace(p.ETags[0])
				if len(tag) > 1024 {
					return nil, errors.New("DAV ETag exceeds limit")
				}
				item.ETag = tag
			}
		}
		if !typeSeen {
			continue
		}
		items = append(items, item)
	}
	return items, nil
}
func discoverDAV(ctx context.Context, client *http.Client, raw string, cred *credential) ([]davItem, error) {
	root, err := davRoot(raw)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", raw, strings.NewReader(davBody))
	if err != nil {
		return nil, errors.New("DAV request construction failed")
	}
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "GoreeCloud-CLI-ADM/"+version)
	if cred != nil {
		if err := cred.apply(req); err != nil {
			return nil, err
		}
	}
	// Clone only the client policy; never follow a redirect or use ambient cookies.
	c := *client
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("DAV redirects refused") }
	res, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("DAV request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 207 {
		return nil, statusError(res.StatusCode)
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil, errors.New("unexpected DAV content encoding")
	}
	if res.ContentLength > xmlMax {
		return nil, errors.New("DAV response too large")
	}
	return parseDAV(res.Body, root)
}
func runDAV(ctx context.Context, args []string, out, logs io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(out, "Usage: gc-adm dav list [--credential-file FILE] HTTPS_COLLECTION_URL")
		return 0
	}
	if args[0] != "list" {
		return 2
	}
	fs := flag.NewFlagSet("dav list", flag.ContinueOnError)
	fs.SetOutput(logs)
	cf := fs.String("credential-file", "", "owner-only exact collection credential JSON")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		return 2
	}
	raw := fs.Arg(0)
	if _, err := davRoot(raw); err != nil {
		fmt.Fprintln(logs, err)
		return 2
	}
	var cred *credential
	if *cf != "" {
		var err error
		cred, err = readCredential(*cf, raw)
		if err != nil {
			fmt.Fprintln(logs, err)
			return 2
		}
	}
	e, err := newEngine(options{Threads: 1, Chunk: 1 << 20, Timeout: 60 * time.Second, SameOrigin: true})
	if err != nil {
		return 2
	}
	defer e.client.CloseIdleConnections()
	items, err := discoverDAV(ctx, e.client, raw, cred)
	if err != nil {
		fmt.Fprintln(logs, err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	if err := json.NewEncoder(out).Encode(items); err != nil {
		return 1
	}
	return 0
}
