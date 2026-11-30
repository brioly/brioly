package vercel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// DefaultBaseURL is the Vercel API. It is where the token is sent unless a
// caller names another address in ClientOptions.
const DefaultBaseURL = "https://api.vercel.com"

// The errors below are answers of the Vercel API itself: they are returned
// only when the body is the API's own error object ({"error": {"code":
// ...}}). A 4xx from anything else on the way (a block page, a proxy, an
// empty body) is ErrNotAPI: it says nothing about the token or the resource.

// ErrDenied is returned when the API refuses the token (401, 403): the
// token is not valid, or its scope does not reach what was asked for.
var ErrDenied = errors.New("vercel: access denied")

// ErrInvalidToken is returned, together with ErrDenied, when the API says
// the token itself is not valid: it is wrong, expired or was deleted. Every
// request with it gets the same answer.
var ErrInvalidToken = errors.New("vercel: the API says the token is not valid")

// ErrNotFound is returned when the API says there is no such thing (404).
var ErrNotFound = errors.New("vercel: not found")

// ErrRejected is returned for any other answer that says the request itself
// is not acceptable (a 400, for one). It says nothing about what the token
// may read: it is a failure, not a refusal, and what an earlier scan saw is
// kept.
var ErrRejected = errors.New("vercel: request not accepted")

// ErrNotAPI is returned for a 4xx whose body is not the API's error object:
// something between here and the API answered (an edge block, a proxy, a
// captive portal), or the API answered in a way it does not document. It is
// a failure that may pass, like an outage: nothing can be concluded from it
// about the token, its scope or what exists.
var ErrNotAPI = errors.New("vercel: the answer did not come from the Vercel API")

// API reads from the Vercel API. path is the path below the base address,
// with its query. what names the request in errors, with placeholders where
// path holds identifiers ("/v9/projects/{project}/domains"), so that an
// error says which request failed without carrying an identifier.
type API interface {
	Get(ctx context.Context, what, path string) (json.RawMessage, error)
}

// Client is an API over HTTPS with an access token. It only ever sends GET
// requests, and the token appears nowhere but in the Authorization header:
// not in an address, an error or a log. Nothing the other end or the network
// wrote is repeated in an error either: every reason is in this program's
// own words.
type Client struct {
	base  string
	token string
	http  *http.Client
	// wait pauses before a retry; tests replace it.
	wait func(ctx context.Context, d time.Duration) error
	// now is the clock a rate limit's reset time is measured against.
	now func() time.Time
}

// ClientOptions adjusts a Client.
type ClientOptions struct {
	// BaseURL replaces DefaultBaseURL, for tests against a stand-in. The
	// token is sent to it, so it must be https or a loopback address.
	BaseURL string
	// NoProxy sends requests straight to the API, whatever HTTPS_PROXY and
	// its relatives say. For a caller that sends someone else's token (a
	// service): a proxy named by the process's environment must not see it.
	// The CLI leaves it false: its user's proxy is the user's own.
	NoProxy bool
}

// NewClient returns a client for the Vercel API. The address is
// DefaultBaseURL unless the options name another; nothing else (a
// configuration file, an answer of the API) can change where the token goes.
func NewClient(token string, opts ...ClientOptions) (*Client, error) {
	var o ClientOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	var transport http.RoundTripper
	if o.NoProxy {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		transport = t
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("vercel: no access token")
	}
	base := o.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !(u.Scheme == "https" || u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, errors.New("vercel: the API address must be an https address")
	}
	return &Client{
		base:  strings.TrimRight(base, "/"),
		token: strings.TrimSpace(token),
		http: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			// A redirect is not followed: the token goes to the address
			// that was configured, or nowhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		wait: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
		now: time.Now,
	}, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// maxRetries bounds how often a rate-limited request is sent again.
const maxRetries = 3

// maxWait bounds one pause before a request is sent again.
const maxWait = 30 * time.Second

// maxBody bounds what is read of one answer.
const maxBody = 64 << 20

// Get implements API.
func (c *Client) Get(ctx context.Context, what, path string) (json.RawMessage, error) {
	for attempt := 0; ; attempt++ {
		body, retryAfter, err := c.get(ctx, what, path)
		if err == nil || retryAfter == 0 || attempt == maxRetries {
			return body, err
		}
		if werr := c.wait(ctx, retryAfter); werr != nil {
			return nil, werr
		}
	}
}

// get sends one request. A positive retryAfter says the API asked the
// caller to slow down and the request may be sent again.
func (c *Client) get(ctx context.Context, what, path string) (json.RawMessage, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("vercel: GET %s: the request could not be made", what)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("vercel: GET %s: %s", what, failure(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, 0, fmt.Errorf("vercel: GET %s: the answer could not be read: %s", what, failure(err))
	}
	if len(body) > maxBody {
		return nil, 0, fmt.Errorf("vercel: GET %s: the answer is larger than %d bytes", what, maxBody)
	}
	// Of an error only two things are read: that it has a code (which makes
	// it the API's own answer) and whether it says the token is not valid.
	// Its code and its message are never repeated: a message can quote the
	// request, identifiers included.
	var env struct {
		Error *struct {
			Code         json.RawMessage `json:"code"`
			InvalidToken bool            `json:"invalidToken"`
		} `json:"error"`
	}
	trimmed := bytes.TrimSpace(body)
	isObject := len(trimmed) > 0 && trimmed[0] == '{'
	parseErr := json.Unmarshal(body, &env)
	fromAPI := isObject && parseErr == nil && env.Error != nil && hasCode(env.Error.Code)
	// The reason is made here from the status code. The status line's own
	// text is whatever the other end wrote, and is not repeated.
	reason := strconv.Itoa(resp.StatusCode)
	if text := http.StatusText(resp.StatusCode); text != "" {
		reason += " " + text
	}
	client4xx := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, c.retryAfter(resp.Header), fmt.Errorf("vercel: GET %s: %s", what, reason)
	case client4xx && !fromAPI:
		return nil, 0, fmt.Errorf("%w: GET %s: %s without the API's error body", ErrNotAPI, what, reason)
	case (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && env.Error.InvalidToken:
		return nil, 0, fmt.Errorf("%w: GET %s: %s (%w)", ErrDenied, what, reason, ErrInvalidToken)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, 0, fmt.Errorf("%w: GET %s: %s", ErrDenied, what, reason)
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, 0, fmt.Errorf("%w: GET %s: %s", ErrNotFound, what, reason)
	case client4xx:
		return nil, 0, fmt.Errorf("%w: GET %s: %s", ErrRejected, what, reason)
	case resp.StatusCode != http.StatusOK:
		return nil, 0, fmt.Errorf("vercel: GET %s: %s", what, reason)
	case !json.Valid(body):
		return nil, 0, fmt.Errorf("vercel: GET %s: the answer is not JSON", what)
	case fromAPI:
		// 200 with an error object: not an answer to read anything from.
		return nil, 0, fmt.Errorf("vercel: GET %s: %s with an error body", what, reason)
	}
	return body, 0, nil
}

// hasCode reports whether an error's code is there: a string that is not
// empty, or a number.
func hasCode(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s != ""
	}
	var n json.Number
	return json.Unmarshal(raw, &n) == nil && n != ""
}

// retryAfter says how long to wait before a rate-limited request is sent
// again: what Retry-After says in seconds, or until the time
// X-RateLimit-Reset names (seconds since 1970), within bounds.
func (c *Client) retryAfter(h http.Header) time.Duration {
	wait := 5 * time.Second
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
		wait = time.Duration(s) * time.Second
	} else if reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && reset > 0 {
		if d := time.Unix(reset, 0).Sub(c.now()); d > 0 {
			wait = d + time.Second
		}
	}
	if wait > maxWait {
		wait = maxWait
	}
	return wait
}

// failure says in words of this program why a request got no answer. The
// error of the HTTP client is not repeated: it names the full address,
// which holds team and project identifiers, the host and port that were
// dialled, and whatever a proxy or a resolver put into it.
func failure(err error) string {
	var dns *net.DNSError
	var unknownCA x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var verification *tls.CertificateVerificationError
	var timeout interface{ Timeout() bool }
	switch {
	case errors.Is(err, context.Canceled):
		return "the request was cancelled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "the request timed out"
	case errors.As(err, &dns):
		return "the host name of the API could not be resolved"
	case errors.As(err, &unknownCA), errors.As(err, &invalid), errors.As(err, &host), errors.As(err, &verification):
		return "the certificate of the other end was not accepted"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "the connection was closed"
	}
	return "the connection failed"
}

// errLimit is the "error" of a list that stopped at its limit.
func errLimit(what string, limit int) error {
	return fmt.Errorf("limit: only the first %d %s are read", limit, what)
}

// errEndless is the error of a list whose pages do not come to an end, or
// do not move forward: what was read of it is not taken for the whole.
var errEndless = errors.New("the list does not end")

// pageSize is how many items one request asks for (the most the API gives).
const pageSize = 100

// page is what one request of a list holds: the items under key, and what
// the API says of the next page.
type page[T any] struct {
	items []T
	// next is pagination.next as the API wrote it: a number (a time), a
	// string (a continuation token) or nothing.
	next json.RawMessage
}

// decodePage reads one page. The API answers a list as an object with the
// items under key and a pagination object; some lists were once answered
// as a bare array, which is read as the whole list.
func decodePage[T any](what, key string, body json.RawMessage) (page[T], error) {
	var p page[T]
	shape := fmt.Errorf("vercel: GET %s: the answer has an unexpected shape", what)
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(body, &p.items); err != nil {
			return p, shape
		}
		return p, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return p, shape
	}
	raw, ok := obj[key]
	if !ok {
		// Without the list this is not the answer that was asked for; it
		// must not be read as "there are none".
		return p, shape
	}
	if string(bytes.TrimSpace(raw)) != "null" {
		if err := json.Unmarshal(raw, &p.items); err != nil {
			return p, shape
		}
	}
	var pg struct {
		Next json.RawMessage `json:"next"`
	}
	if raw, ok := obj["pagination"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		if err := json.Unmarshal(raw, &pg); err != nil {
			return p, shape
		}
	}
	if n := bytes.TrimSpace(pg.Next); len(n) > 0 && string(n) != "null" {
		p.next = n
	}
	return p, nil
}

// cursor is pagination.next of a page: where the next page starts.
type cursor struct {
	value string
	// token: a continuation token (the API writes it as a string), not a
	// time in milliseconds (a number).
	token bool
}

// parseCursor reads pagination.next. The API has two forms, a time and a
// continuation token; anything else is not followed.
func parseCursor(next json.RawMessage) (cursor, bool) {
	if len(next) == 0 || len(next) > 1024 {
		return cursor{}, false
	}
	if next[0] == '"' {
		var s string
		if err := json.Unmarshal(next, &s); err != nil || s == "" {
			return cursor{}, false
		}
		return cursor{value: s, token: true}, true
	}
	for _, c := range next {
		if c < '0' || c > '9' {
			return cursor{}, false
		}
	}
	return cursor{value: string(next)}, true
}

// list reads a paginated list: the items under key of every page, at most
// max of them. id names an item, so that an item listed twice is read once.
// An item without a name is returned as it is. When the list is longer than
// max, the first max items are returned with an errLimit error; any other
// error returns no items.
//
// A time goes back to the API as "until", a continuation token as "from",
// which is where the API documents each. A page that follows another and
// holds only what was already read is an error: the list is not moving
// forward, and what was read of it is never taken for the whole. So is a
// next page after one that brought nothing new.
//
// The page size: should the API not accept the one asked for on the first
// request of a list (it documents the most it gives for some lists only),
// the list is read in pages of the API's own size.
func list[T any](ctx context.Context, api API, what, path, key string, max int, id func(T) string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	size := "limit=" + strconv.Itoa(pageSize)
	var cur *cursor
	// Every page but the last must bring something new (below), so a list
	// is read in at most max+1 requests and the one second try, however
	// small its pages are.
	for n := 0; ; n++ {
		if n > max+2 {
			return nil, fmt.Errorf("vercel: GET %s: %w", what, errEndless)
		}
		var query []string
		if size != "" {
			query = append(query, size)
		}
		if cur != nil {
			param := "until"
			if cur.token {
				param = "from"
			}
			query = append(query, param+"="+url.QueryEscape(cur.value))
		}
		full := path
		if len(query) > 0 {
			full += sep + strings.Join(query, "&")
		}
		body, err := api.Get(ctx, what, full)
		if errors.Is(err, ErrRejected) && cur == nil && size != "" {
			size = ""
			continue
		}
		if err != nil {
			return nil, err
		}
		p, err := decodePage[T](what, key, body)
		if err != nil {
			return nil, err
		}
		fresh, named := 0, 0
		for _, it := range p.items {
			k := id(it)
			if k == "" {
				// Kept, for the caller to say that it is not usable; it
				// does not count as the list moving forward.
				all = append(all, it)
				continue
			}
			named++
			if seen[k] {
				continue
			}
			seen[k] = true
			fresh++
			all = append(all, it)
		}
		// A page after the first that holds only what was already read: the
		// list did not move forward, whatever the page says comes next.
		if cur != nil && named > 0 && fresh == 0 {
			return nil, fmt.Errorf("vercel: GET %s: %w", what, errEndless)
		}
		if len(all) > max {
			return all[:max], errLimit(key, max)
		}
		if p.next == nil {
			return all, nil
		}
		// A next page after one that brought nothing new.
		if fresh == 0 {
			return nil, fmt.Errorf("vercel: GET %s: %w", what, errEndless)
		}
		c, ok := parseCursor(p.next)
		if !ok {
			return nil, fmt.Errorf("vercel: GET %s: the answer names a next page in a form that is not known", what)
		}
		cur = &c
	}
}
