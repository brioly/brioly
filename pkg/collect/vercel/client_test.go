package vercel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brioly/brioly/pkg/facts"
)

const clientToken = "vercel-client-test-token-1111"

func testClient(t *testing.T, url string) *Client {
	t.Helper()
	c, err := NewClient(clientToken, ClientOptions{BaseURL: url})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientRefusesAnAddressThatIsNotHTTPS(t *testing.T) {
	for _, base := range []string{"http://api.example.com", "ftp://127.0.0.1", "api.example.com", "http://127.0.0.1.example.com",
		"https://user:pass@api.example.com", "https://api.example.com?teamId=x"} {
		if _, err := NewClient(clientToken, ClientOptions{BaseURL: base}); err == nil {
			t.Errorf("NewClient with %q accepted an address the token must not be sent to", base)
		}
	}
	if _, err := NewClient(" "); err == nil {
		t.Error("NewClient accepted an empty token")
	}
	c, err := NewClient(clientToken)
	if err != nil || c.base != DefaultBaseURL {
		t.Errorf("default address: %v %v", c, err)
	}
}

// A redirect is not followed: the token goes to the configured address only.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.Write([]byte(`{"teams":[],"pagination":{"count":0,"next":null,"prev":null}}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/v2/teams", http.StatusFound)
	}))
	defer srv.Close()
	if _, err := testClient(t, srv.URL).Get(context.Background(), "/v2/teams", "/v2/teams"); err == nil {
		t.Error("a redirect was treated as an answer")
	}
	if elsewhere.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// The token is in the Authorization header and nowhere else, and every
// request is a GET.
func TestTheTokenIsOnlyInTheHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("a %s request was sent", r.Method)
		}
		if strings.Contains(r.URL.RequestURI(), clientToken) {
			t.Errorf("the token is in the address: %s", r.URL.RequestURI())
		}
		if r.Header.Get("Authorization") != "Bearer "+clientToken {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		for name, values := range r.Header {
			if name != "Authorization" && strings.Contains(strings.Join(values, " "), clientToken) {
				t.Errorf("the token is in the %s header", name)
			}
		}
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := testClient(t, srv.URL).Get(context.Background(), "/v2/teams", "/v2/teams?limit=100"); err != nil {
		t.Fatal(err)
	}
}

// Whatever an answer or a failure says, an error never carries the token,
// the identifiers in the address, or the address itself in any form: not
// with its scheme, and not as the host and port that were dialled.
func TestErrorsCarryNeitherTokenNorAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		// An API (or a proxy in between) that echoes the request.
		w.Write([]byte(`{"error":{"code":"forbidden ` + r.Header.Get("Authorization") + `","message":"bad header ` + r.Header.Get("Authorization") + ` for ` + r.URL.RequestURI() + `\nsecond line"}}`))
	}))
	c := testClient(t, srv.URL)
	const what, path = "/v9/projects/{project}/domains", "/v9/projects/prj_0000000000000000abcd/domains?teamId=team_00000000000000001234&limit=100"
	_, err := c.Get(context.Background(), what, path)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("a 403 with the API's error body gave %v", err)
	}
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := net.SplitHostPort(hostPort)
	check := func(err error) {
		t.Helper()
		for _, never := range []string{clientToken, "prj_0000000000000000abcd", "team_00000000000000001234", "\n", srv.URL, hostPort, "127.0.0.1", port, "bad header", "second line"} {
			if strings.Contains(err.Error(), never) {
				t.Errorf("error carries %q: %v", never, err)
			}
		}
		if !strings.Contains(err.Error(), what) {
			t.Errorf("error does not name the request: %v", err)
		}
	}
	check(err)
	// The connection fails: the HTTP client's own error names the address.
	srv.Close()
	_, err = c.Get(context.Background(), what, path)
	if err == nil {
		t.Fatal("no error from a closed server")
	}
	check(err)
	if want := "vercel: GET " + what + ": the connection was refused"; err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
	// Failures whose own text names a host, a proxy or an address: none of
	// it is repeated, and each is a failure that may pass.
	for want, cause := range map[string]error{
		"the host name of the API could not be resolved": &net.DNSError{Err: "no such host", Name: "api.example.test", Server: "192.0.2.53:53", IsNotFound: true},
		"the request timed out":                          &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, Err: context.DeadlineExceeded},
		"the connection failed":                          errors.New("proxyconnect tcp: dial tcp 192.0.2.9:3128: no route to host for " + clientToken),
	} {
		c.http.Transport = failing{cause}
		_, err = c.Get(context.Background(), what, path)
		if err == nil || stable(err) || err.Error() != "vercel: GET "+what+": "+want {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
}

// failing is a transport on which every request fails with err.
type failing struct{ err error }

func (f failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func TestClientWaitsWhenRateLimited(t *testing.T) {
	var n atomic.Int32
	reset := time.Date(2026, 1, 2, 3, 4, 25, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch n.Add(1) {
		case 1:
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow down","limit":{"remaining":0,"reset":1,"total":6}}}`))
		case 2: // no Retry-After: the reset time says when
			w.Header().Set("X-RateLimit-Reset", fmt.Sprint(reset.Unix()))
			w.WriteHeader(http.StatusTooManyRequests)
		case 3: // far in the future: bounded
			w.Header().Set("X-RateLimit-Reset", fmt.Sprint(reset.Add(240*time.Hour).Unix()))
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			if n.Load() < 0 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":null,"prev":null}}`))
		}
	}))
	defer srv.Close()
	c := testClient(t, srv.URL)
	var waited []time.Duration
	c.wait = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }
	c.now = func() time.Time { return reset.Add(-9 * time.Second) }
	items, err := list(context.Background(), c, "/x", "/x", "teams", 10, func(t team) string { return t.ID })
	if err != nil || len(items) != 1 {
		t.Fatalf("items %v, err %v", items, err)
	}
	if len(waited) != 3 || waited[0] != 7*time.Second || waited[1] != 10*time.Second || waited[2] != maxWait {
		t.Errorf("waited %v, want 7s, 10s and the longest wait", waited)
	}
	// It gives up after a few tries instead of waiting for ever.
	n.Store(-100)
	if _, err := c.Get(context.Background(), "/x", "/x"); err == nil || stable(err) {
		t.Errorf("an API that never stopped rate limiting gave %v, want a failure that may pass", err)
	}
}

// The two forms of pagination the API has (a time goes back as "until", a
// continuation token as "from"), a list that is answered whole, and lists
// that do not behave: none is read for ever, and none that did not end is
// taken for the whole.
func TestListFollowsPagesAndStops(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if q.Get("limit") != "100" && r.URL.Path != "/small" {
			t.Errorf("limit = %q", q.Get("limit"))
		}
		switch r.URL.Path {
		case "/times": // pagination.next is a time, passed back as until
			switch q.Get("until") {
			case "":
				w.Write([]byte(`{"teams":[{"id":"a"},{"id":"b"}],"pagination":{"count":2,"next":1540095775951,"prev":null}}`))
			case "1540095775951":
				w.Write([]byte(`{"teams":[{"id":"c"}],"pagination":{"count":1,"next":null,"prev":1}}`))
			default:
				t.Errorf("until = %q", q.Get("until"))
			}
		case "/tokens": // a continuation token, passed back as from
			switch q.Get("from") {
			case "":
				w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":"JBSWY3DP+/="}}`))
			case "JBSWY3DP+/=":
				w.Write([]byte(`{"teams":[{"id":"b"}],"pagination":{"count":1,"next":null}}`))
			default:
				t.Errorf("from = %q", q.Get("from"))
			}
		case "/repeats": // "from" does not move the list: the same page again
			if q.Get("until") != "" {
				// What a list that takes the token as "until" might answer:
				// nothing, and no next page. Asking this way would end the
				// list two items in and call it whole.
				t.Errorf("a continuation token was sent as until")
				w.Write([]byte(`{"teams":[],"pagination":{"count":0,"next":null}}`))
				return
			}
			w.Write([]byte(`{"teams":[{"id":"a"},{"id":"b"}],"pagination":{"count":2,"next":"TOKEN"}}`))
		case "/inclusive": // the last page starts with the item the page before ended with
			if q.Get("until") == "" {
				w.Write([]byte(`{"teams":[{"id":"a"},{"id":"b"}],"pagination":{"count":2,"next":5,"prev":null}}`))
			} else {
				w.Write([]byte(`{"teams":[{"id":"b"},{"id":"c"}],"pagination":{"count":2,"next":null,"prev":5}}`))
			}
		case "/boundary": // a last page that holds nothing but that item
			if q.Get("until") == "" {
				w.Write([]byte(`{"teams":[{"id":"a"},{"id":"b"}],"pagination":{"count":2,"next":5,"prev":null}}`))
			} else {
				w.Write([]byte(`{"teams":[{"id":"b"}],"pagination":{"count":1,"next":null,"prev":5}}`))
			}
		case "/refuses-token": // the next page is not accepted
			if q.Get("from") != "" {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":{"code":"bad_request","message":"Invalid from"}}`))
				return
			}
			w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":"TOKEN"}}`))
		case "/exact": // a last page that is empty
			if q.Get("until") == "" {
				w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":9,"prev":null}}`))
			} else {
				w.Write([]byte(`{"teams":[],"pagination":{"count":0,"next":null,"prev":9}}`))
			}
		case "/whole":
			w.Write([]byte(`[{"id":"a"},{"id":"b"}]`))
		case "/small": // a list that does not accept the page size asked for
			switch {
			case q.Get("limit") != "":
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":{"code":"bad_request","message":"Invalid limit"}}`))
			case q.Get("until") == "":
				w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":7,"prev":null}}`))
			default:
				w.Write([]byte(`{"teams":[{"id":"b"}],"pagination":{"count":1,"next":null,"prev":null}}`))
			}
		case "/null":
			w.Write([]byte(`{"teams":null,"pagination":null}`))
		case "/same": // the same page again and again
			w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":5}}`))
		case "/long": // new items for ever
			w.Write([]byte(fmt.Sprintf(`{"teams":[{"id":"t%d"}],"pagination":{"count":1,"next":%d}}`, calls.Load(), calls.Load())))
		case "/odd": // a next page in a form nobody documented
			w.Write([]byte(`{"teams":[{"id":"a"}],"pagination":{"count":1,"next":{"cursor":"x"}}}`))
		case "/other": // an object that is not the list that was asked for
			w.Write([]byte(`{"projects":[{"id":"a"}]}`))
		case "/text":
			w.Write([]byte(`teams: none`))
		}
	}))
	defer srv.Close()
	c := testClient(t, srv.URL)
	read := func(path string, max int) ([]team, error) {
		return list(context.Background(), c, path, path, "teams", max, func(t team) string { return t.ID })
	}
	// A last page that repeats the item the page before ended with is the
	// end of the list, every time: the API said there is no next page.
	for path, want := range map[string]int{"/times": 3, "/tokens": 2, "/exact": 1, "/inclusive": 3, "/boundary": 2, "/whole": 2, "/null": 0, "/small": 2} {
		items, err := read(path, 10)
		if err != nil || len(items) != want {
			t.Errorf("%s: %d items, err %v; want %d", path, len(items), err, want)
		}
	}
	// None of these is ever a list that was read: a page that brings
	// nothing new and names a next page, a next page that is not accepted,
	// and answers that are not the list.
	for _, path := range []string{"/same", "/repeats", "/refuses-token", "/odd", "/other", "/text"} {
		items, err := read(path, 10)
		if err == nil || items != nil || stable(err) || isLimit(err) {
			t.Errorf("%s: %d items, err %v; want no items and a failure that may pass", path, len(items), err)
		}
	}
	before := calls.Load()
	items, err := read("/long", 250)
	if !isLimit(err) || len(items) != 250 || !strings.Contains(err.Error(), "only the first 250 teams are read") {
		t.Errorf("/long: %d items, err %v; want the first 250 and the limit", len(items), err)
	}
	if n := calls.Load() - before; n > 252 {
		t.Errorf("/long: %d requests for a limit of 250", n)
	}
}

// A 4xx is the API's refusal only when the body is the API's own error
// object. A block page, a proxy's answer or an empty body says nothing
// about the token or the resource: it is ErrNotAPI, a failure that may pass.
// The first two bodies are what the API documents for a token that is not
// valid and for a request that has none.
func TestOnlyTheAPIsOwnAnswerIsARefusal(t *testing.T) {
	const html = `<!DOCTYPE html><html><head><title>Attention Required!</title></head><body>Sorry, you have been blocked</body></html>`
	cases := []struct {
		name   string
		status int
		ctype  string
		body   string
		want   error
	}{
		{"token not valid", 403, "application/json", `{"error":{"code":"forbidden","message":"Not authorized","invalidToken":true}}`, ErrInvalidToken},
		{"no token", 403, "application/json", `{"error":{"code":"forbidden","message":"Not authorized","missingToken":true}}`, ErrDenied},
		{"out of the token's scope", 403, "application/json", `{"error":{"code":"forbidden","message":"Not authorized"}}`, ErrDenied},
		{"not authorized", 401, "application/json", `{"error":{"code":"unauthorized","message":"no"}}`, ErrDenied},
		{"no such thing", 404, "application/json", `{"error":{"code":"not_found","message":"Project not found"}}`, ErrNotFound},
		{"a version that was retired", 410, "application/json", `{"error":{"code":"gone","message":"This endpoint is gone"}}`, ErrNotFound},
		{"bad request", 400, "application/json", `{"error":{"code":"bad_request","message":"Invalid limit"}}`, ErrRejected},
		{"a code that is a number", 403, "application/json", `{"error":{"code":403,"message":"no"}}`, ErrDenied},
		{"block page", 403, "text/html", html, ErrNotAPI},
		{"block page, 401", 401, "text/html", html, ErrNotAPI},
		{"plain 400", 400, "text/plain", "Bad Request", ErrNotAPI},
		{"plain 404", 404, "text/plain", "404 page not found", ErrNotAPI},
		{"empty 403", 403, "", "", ErrNotAPI},
		{"JSON that is not the error object", 403, "application/json", `{"error":"forbidden"}`, ErrNotAPI},
		{"an error without a code", 403, "application/json", `{"error":{"message":"no","invalidToken":true}}`, ErrNotAPI},
		{"an error with an empty code", 403, "application/json", `{"error":{"code":"","invalidToken":true}}`, ErrNotAPI},
		{"somebody else's envelope", 403, "application/json", `{"success":false,"errors":[{"code":1000}]}`, ErrNotAPI},
		{"a list", 403, "application/json", `[{"error":{"code":"forbidden"}}]`, ErrNotAPI},
	}
	var now atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := cases[now.Load()]
		if c.ctype != "" {
			w.Header().Set("Content-Type", c.ctype)
		}
		w.WriteHeader(c.status)
		w.Write([]byte(c.body))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL)
	for i, tc := range cases {
		now.Store(int32(i))
		_, err := c.Get(context.Background(), "/v2/teams", "/v2/teams")
		want := map[error]bool{tc.want: true}
		if tc.want == ErrInvalidToken {
			want[ErrDenied] = true // a token that is not valid is also refused
		}
		for _, kind := range []error{ErrDenied, ErrInvalidToken, ErrNotFound, ErrRejected, ErrNotAPI} {
			if got := errors.Is(err, kind); got != want[kind] {
				t.Errorf("%s (%d): errors.Is(%v) = %v; the error is %v", tc.name, tc.status, kind, got, err)
			}
		}
		// Only the API's own refusals (no access, no such thing) stay the
		// same until someone changes something. A request that is not
		// accepted is not a refusal, and the rest may pass: earlier facts
		// are kept.
		if stable(err) != (tc.want != ErrNotAPI && tc.want != ErrRejected) {
			t.Errorf("%s: stable = %v", tc.name, stable(err))
		}
		for _, never := range []string{"blocked", "Not authorized", "Project not found", "forbidden", "not_found", "Invalid limit", "Attention"} {
			if strings.Contains(err.Error(), never) {
				t.Errorf("%s: the error repeats the body: %v", tc.name, err)
			}
		}
	}
}

// An answer that is not what the API documents is never read as "there is
// nothing": 200 with an error object, 200 that is not JSON, 5xx.
func TestOddAnswersAreFailuresThatMayPass(t *testing.T) {
	cases := []struct {
		status int
		body   string
	}{
		{200, `{"error":{"code":"internal","message":"x"}}`},
		{200, `<html>maintenance</html>`},
		{200, ``},
		{500, `{"error":{"code":"internal_server_error","message":"x"}}`},
		{502, `bad gateway`},
		{408, `{"error":{"code":"timeout","message":"x"}}`},
	}
	var now atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := cases[now.Load()]
		w.WriteHeader(c.status)
		w.Write([]byte(c.body))
	}))
	defer srv.Close()
	c := testClient(t, srv.URL)
	for i, tc := range cases {
		now.Store(int32(i))
		items, err := list(context.Background(), c, "/v2/teams", "/v2/teams", "teams", 10, func(t team) string { return t.ID })
		if err == nil || items != nil || stable(err) {
			t.Errorf("%d %q: items %v, err %v; want a failure that may pass", tc.status, tc.body, items, err)
		}
	}
}

// The status line's text is the other end's to write. It is not repeated:
// an upstream that echoes the Authorization header there gets none of it
// into an error.
func TestTheStatusLinesTextIsNotRepeated(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, _ := conn.Read(buf)
				auth := ""
				for _, line := range strings.Split(string(buf[:n]), "\r\n") {
					if strings.HasPrefix(line, "Authorization: Bearer ") {
						auth = strings.TrimPrefix(line, "Authorization: Bearer ")
					}
				}
				status := "403"
				if strings.Contains(string(buf[:n]), "GET /five") {
					status = "502"
				}
				body := `{"error":{"code":"forbidden","message":"x","invalidToken":true}}`
				// Part of the token, as a proxy that logs its input might.
				fmt.Fprintf(conn, "HTTP/1.1 %s Denied for %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
					status, auth[4:], len(body), body)
			}()
		}
	}()
	c := testClient(t, "http://"+ln.Addr().String())
	for _, path := range []string{"/four", "/five"} {
		_, err := c.Get(context.Background(), path, path)
		if err == nil {
			t.Fatalf("%s: no error", path)
		}
		if strings.Contains(err.Error(), clientToken[4:]) || strings.Contains(err.Error(), clientToken[8:16]) || strings.Contains(err.Error(), "Denied for") {
			t.Errorf("%s: the error repeats the status line: %v", path, err)
		}
	}
	// The reason is made from the status code, and what the API said of the
	// token is said in this program's own words.
	_, err = c.Get(context.Background(), "/four", "/four")
	if want := "vercel: access denied: GET /four: 403 Forbidden (vercel: the API says the token is not valid)"; err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
}

// A caller that sends someone else's token does not let the environment
// name a proxy for it.
func TestNoProxy(t *testing.T) {
	c, err := NewClient(clientToken, ClientOptions{NoProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Errorf("with NoProxy the transport is %T and may still use a proxy", c.http.Transport)
	}
	c, _ = NewClient(clientToken)
	if c.http.Transport != nil {
		t.Error("without NoProxy the default transport, which honours the environment, is not used")
	}
}

// What is decoded of an answer has no place for a value: the structs are
// the proof that a value cannot be kept, so their fields are pinned here.
func TestWhatIsDecodedHasNoPlaceForAValue(t *testing.T) {
	raw := `{"id":"env_1","key":"API_KEY","type":"plain","target":["production"],"value":"V1","vsmValue":"V2","legacyValue":"V3",
		"comment":"V4","internalContentHint":{"encryptedValue":"V5"},"contentHint":{"type":"x","storeId":"V6"}}`
	var v envVar
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", v); got != "{Key:API_KEY Target:{list:[production] unreadable:false} CustomEnvironmentIDs:[] hostRefs:[]}" {
		t.Errorf("an environment variable decodes to %s", got)
	}
	// Of a plain-text value that holds an address, the fingerprint of its
	// host name is what comes out, and nothing else of the value: not for
	// an encrypted or a sensitive variable, whatever its value looks like.
	for typ, want := range map[string]string{"plain": "[" + facts.RefHash("api.example.com") + "]", "encrypted": "[]", "sensitive": "[]", "secret": "[]", "system": "[]", "": "[]", "Plain": "[]"} {
		raw := `{"key":"API_URL","type":"` + typ + `","target":["production"],"value":"https://api.example.com/V2?x=V3","vsmValue":"https://v.example.com","comment":"https://c.example.com"}`
		var v envVar
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%+v", v); got != "{Key:API_URL Target:{list:[production] unreadable:false} CustomEnvironmentIDs:[] hostRefs:"+want+"}" {
			t.Errorf("a %q variable decodes to %s", typ, got)
		}
	}
	// A type in a form this program does not know fails nothing: the name
	// is read as before, and the value is not looked at.
	for _, typ := range []string{`5`, `["plain"]`, `{"a":"plain"}`, `null`} {
		var v envVar
		if err := json.Unmarshal([]byte(`{"key":"API_URL","type":`+typ+`,"target":["production"],"value":"https://api.example.com"}`), &v); err != nil || v.Key != "API_URL" || len(v.hostRefs) != 0 {
			t.Errorf("a variable of type %s: %+v, %v", typ, v, err)
		}
	}
	var l link
	if err := json.Unmarshal([]byte(`{"type":"github","org":"acme","repo":"web","productionBranch":"main","gitCredentialId":"V1",
		"deployHooks":[{"url":"https://api.vercel.com/v1/integrations/deploy/V2"}]}`), &l); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", l); strings.Contains(got, "V1") || strings.Contains(got, "V2") {
		t.Errorf("a link decodes to %s", got)
	}
	var d domain
	if err := json.Unmarshal([]byte(`{"name":"a.example.com","verified":false,"verification":[{"type":"TXT","value":"V1"}]}`), &d); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", d); strings.Contains(got, "V1") {
		t.Errorf("a domain decodes to %s", got)
	}
	var p protection
	if err := json.Unmarshal([]byte(`{"deploymentType":"production","addresses":[{"value":"198.51.100.1","note":"V1"}],"password":"V2"}`), &p); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", p); got != "{known:true scope:production}" {
		t.Errorf("a protection decodes to %s", got)
	}
}
