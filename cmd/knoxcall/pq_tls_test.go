//go:build go1.24

// Post-quantum TLS for the CLI (pqc-readiness plan item Q12).
//
// The CLI carries refresh tokens, access tokens and workload credentials. A
// key exchange an adversary can record today and break later exposes all of
// them, so every call the CLI makes must offer the hybrid X25519MLKEM768, and
// the binary people actually install must be built to offer it.
//
// tls.X25519MLKEM768 is a Go 1.24 API. The build constraint makes this file's
// language version 1.24 (so go vet's stdversion check accepts it) while
// go.mod stays at 1.23 for library consumers.

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/knoxcall/sdk-go/internal/clilogin"
)

// cliFactory names the construction under test in every failure message.
const cliFactory = "newApp().http (the *http.Client main() builds; every CLI request goes out on it)"

// lockedBuffer is an io.Writer safe for the server's error log, which is
// written from connection goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mlkemOnlyServer is a TLS 1.3 server whose only key exchange is
// X25519MLKEM768. It records the groups every ClientHello offered (a property
// of the client alone, read before the server's own settings apply) and every
// request that completed a handshake.
type mlkemOnlyServer struct {
	*httptest.Server
	errLog lockedBuffer

	mu       sync.Mutex
	hellos   [][]tls.CurveID
	requests []string
}

func (s *mlkemOnlyServer) offered() [][]tls.CurveID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.hellos)
}

func (s *mlkemOnlyServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func startMLKEMOnlyServer(t *testing.T, h http.HandlerFunc) *mlkemOnlyServer {
	t.Helper()
	s := &mlkemOnlyServer{}
	s.Server = httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(&s.errLog, "", 0)
	s.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.hellos = append(s.hellos, slices.Clone(hello.SupportedCurves))
			s.mu.Unlock()
			return nil, nil // keep the config above
		},
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// trustTestServer returns a copy of hc that also trusts srv's self-signed
// certificate, and changes nothing else. The transport is cloned from the one
// hc uses (http.DefaultTransport when nil) and so is its tls.Config, so
// CurvePreferences, MinVersion and every other TLS decision stay the
// factory's. RootCAs is trust, not key exchange.
func trustTestServer(t *testing.T, hc *http.Client, srv *httptest.Server) *http.Client {
	t.Helper()
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("%s uses a %T transport; this test can only add trust to an *http.Transport without replacing the TLS settings under test", cliFactory, rt)
	}
	tr = tr.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	cp := *hc
	cp.Transport = tr
	return &cp
}

// pinCurves returns a copy of a trustTestServer client offering only curves.
func pinCurves(hc *http.Client, curves ...tls.CurveID) *http.Client {
	tr := hc.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.CurvePreferences = curves
	cp := *hc
	cp.Transport = tr
	return &cp
}

// defaultGODEBUG reports the GODEBUG defaults compiled into a binary's build
// info ("" when it records none).
func defaultGODEBUG(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "DefaultGODEBUG" {
			return s.Value
		}
	}
	return ""
}

// godebugValue returns key's value in a DefaultGODEBUG string, and whether it
// is listed. An unlisted key means the toolchain's own default.
func godebugValue(defaults, key string) (string, bool) {
	for _, kv := range strings.Split(defaults, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v, true
		}
	}
	return "", false
}

func thisBinaryGODEBUG() string {
	info, _ := debug.ReadBuildInfo()
	return defaultGODEBUG(info)
}

// TestCLIOffersX25519MLKEM768OnEveryCall drives a whole CLI session — login,
// a whoami that has to refresh its token, an AI token exchange and logout —
// through newApp()'s real HTTP client against a server that accepts nothing
// but X25519MLKEM768. Each command gets a fresh app, as each real invocation
// is a fresh process. Only trust in the test certificate, output capture, the
// poll sleeper and the browser launcher are substituted; none of them carries
// a TLS decision.
func TestCLIOffersX25519MLKEM768OnEveryCall(t *testing.T) {
	// Measure the binary's built-in default, not an inherited override:
	// assigning GODEBUG re-reads the settings at run time.
	t.Setenv("GODEBUG", "")
	godebug := thisBinaryGODEBUG()

	isolateEnv(t)
	t.Setenv(subjectTokenEnv, "header.payload.sig")

	var srv *mlkemOnlyServer
	srv = startMLKEMOnlyServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm() // best-effort: JSON bodies leave PostForm empty, which the switch below handles
		label := r.Method + " " + r.URL.Path
		if g := r.PostForm.Get("grant_type"); g != "" {
			label += " grant_type=" + g
		}
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			t.Errorf("%s arrived without TLS 1.3", label)
		}
		srv.mu.Lock()
		srv.requests = append(srv.requests, label)
		srv.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch label {
		case "POST /oauth/device_authorization":
			reply(map[string]any{
				"device_code":      "dc_pq",
				"user_code":        "PQPQ-PQPQ",
				"verification_uri": srv.URL + "/oauth/activate",
				"expires_in":       900,
				"interval":         1,
			})
		case "POST /oauth/token grant_type=" + clilogin.DeviceGrant:
			// expires_in 30 is inside the SDK's 60s refresh-ahead window, so
			// the whoami below must run the refresh_token grant.
			reply(map[string]any{
				"access_token":  "kc_pq_first",
				"refresh_token": "rt_pq_first",
				"token_type":    "Bearer",
				"expires_in":    30,
				"tenant":        "acme",
				"client_id":     "kc_cli_real",
			})
		case "POST /oauth/token grant_type=refresh_token":
			if got := r.PostForm.Get("refresh_token"); got != "rt_pq_first" {
				t.Errorf("refresh grant sent refresh_token %q, want the stored rt_pq_first", got)
			}
			reply(map[string]any{
				"access_token":  "kc_pq_fresh",
				"refresh_token": "rt_pq_fresh",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "GET /v1/account":
			if got := r.Header.Get("Authorization"); got != "Bearer kc_pq_fresh" {
				t.Errorf("GET /v1/account Authorization = %q, want the refreshed token", got)
			}
			reply(map[string]any{"data": map[string]any{"slug": "acme", "name": "Acme Corp"}})
		case "POST /v1/oauth/token":
			reply(map[string]any{
				"access_token":      "kc_live_agt_pq",
				"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
				"token_type":        "Bearer",
				"expires_in":        900,
			})
		case "POST /oauth/revoke", "GET /premise":
			reply(map[string]any{})
		default:
			t.Errorf("unexpected request %s", label)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	trusted := trustTestServer(t, newApp().http, srv.Server)

	// Premise: the server really refuses classical key exchange. Without
	// this, a green result could mean the server accepts anything.
	t.Run("premise: a client pinned to X25519 is refused", func(t *testing.T) {
		before := len(srv.offered())
		resp, err := pinCurves(trusted, tls.X25519).Get(srv.URL + "/premise")
		if err == nil {
			resp.Body.Close()
			t.Fatalf("a client offering only X25519 completed a request; the server is not restricted to X25519MLKEM768, so nothing below proves anything")
		}
		if !strings.Contains(err.Error(), "handshake failure") {
			t.Fatalf("the X25519-only client failed, but not on the key exchange (want a handshake_failure alert): %v", err)
		}
		hellos := srv.offered()[before:]
		if len(hellos) == 0 || !slices.Equal(hellos[len(hellos)-1], []tls.CurveID{tls.X25519}) {
			t.Fatalf("the server did not see the X25519-only ClientHello it refused; it saw %v", hellos)
		}
		if slices.Contains(srv.seen(), "GET /premise") {
			t.Fatal("the refused client's request reached the handler")
		}
	})

	// Premise: the trust setup works, and an ML-KEM handshake can complete in
	// this binary at all, so a CLI failure below is the CLI's.
	t.Run("premise: a client pinned to X25519MLKEM768 completes", func(t *testing.T) {
		resp, err := pinCurves(trusted, tls.X25519MLKEM768).Get(srv.URL + "/premise")
		if err != nil {
			t.Fatalf("a client offering only X25519MLKEM768 could not reach the test server: %v\n"+
				"crypto/tls intersects CurvePreferences with the binary's default groups, so tlsmlkem=0 removes "+
				"X25519MLKEM768 from every config in the process, client and server alike.\n"+
				"this test binary's DefaultGODEBUG: %s\nserver log:\n%s", err, godebug, srv.errLog.String())
		}
		resp.Body.Close()
	})

	commands := [][]string{
		{"login", "--no-browser", "--base-url", srv.URL},
		{"whoami"},
		{"ai", "exchange", "--base-url", srv.URL},
		{"logout"},
	}
	for _, argv := range commands {
		before := len(srv.offered())
		a := newApp()
		a.http = trustTestServer(t, a.http, srv.Server)
		var stdout, stderr bytes.Buffer
		a.stdout, a.stderr = &stdout, &stderr
		a.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
		a.openBrowser = func(string) error { return nil }

		rc := a.run(context.Background(), argv)
		hellos := srv.offered()[before:]
		if rc != 0 {
			t.Errorf("`knoxcall %s` failed against a server that accepts only X25519MLKEM768: exit %d\n"+
				"stderr: %s\nthe ClientHellos %s sent offered: %v\n"+
				"this test binary's DefaultGODEBUG: %s\nserver log:\n%s",
				strings.Join(argv, " "), rc, strings.TrimSpace(stderr.String()), cliFactory, hellos, godebug, srv.errLog.String())
			continue
		}
		if len(hellos) == 0 {
			t.Errorf("`knoxcall %s` exited 0 but the server saw no ClientHello from it", strings.Join(argv, " "))
		}
		t.Logf("`knoxcall %s`: %d ClientHello(s), offering %v", strings.Join(argv, " "), len(hellos), hellos)
		for _, h := range hellos {
			if !slices.Contains(h, tls.X25519MLKEM768) {
				t.Errorf("`knoxcall %s`: %s sent a ClientHello without X25519MLKEM768: %v", strings.Join(argv, " "), cliFactory, h)
			}
		}
	}

	// logout's revoke is best-effort (its error is not reported), so a
	// refused handshake there would still exit 0: the request list is the proof.
	want := []string{
		"POST /oauth/device_authorization",
		"POST /oauth/token grant_type=" + clilogin.DeviceGrant,
		"POST /oauth/token grant_type=refresh_token",
		"GET /v1/account",
		"POST /v1/oauth/token",
		"POST /oauth/revoke",
	}
	got := slices.DeleteFunc(srv.seen(), func(s string) bool { return s == "GET /premise" })
	if !slices.Equal(got, want) {
		t.Errorf("over X25519MLKEM768 the server received:\n  %s\nwant every CLI call:\n  %s",
			strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// TestGoInstalledCLIDefaultsToX25519MLKEM768 builds the CLI the way it is
// published and installed, `go install github.com/knoxcall/sdk-go/cmd/knoxcall@<version>`,
// and reads the GODEBUG defaults compiled into that binary.
//
// The two ways to build this CLI do not read the same inputs. `go install
// pkg@version` has no main module of its own (the go command's NoRoot mode):
// it takes the module's go line, but a go.mod `godebug` line applies only to
// the main module, so it is ignored there. A `godebug tlsmlkem=1` line in
// go.mod therefore turns ML-KEM on for a checkout build, for `go list`, and
// for this package's tests, and leaves every installed CLI classical-only.
// The session test above cannot see that difference; this one can.
//
// The module is served from a file:// GOPROXY built from this checkout. No
// network is used.
func TestGoInstalledCLIDefaultsToX25519MLKEM768(t *testing.T) {
	const modPath = "github.com/knoxcall/sdk-go"
	const version = "v0.0.0-pqtls"

	gocmd, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go command is not on PATH (go test puts GOROOT/bin first): %v", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(wd, "..", "..")
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("module root not found two levels above cmd/knoxcall: %v", err)
	}
	if !bytes.HasPrefix(gomod, []byte("module "+modPath+"\n")) {
		t.Fatalf("%s/go.mod does not declare module %s", root, modPath)
	}

	tmp := t.TempDir()
	vdir := filepath.Join(tmp, "proxy", filepath.FromSlash(modPath), "@v")
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		t.Fatal(err)
	}
	info := fmt.Sprintf(`{"Version":%q,"Time":"2026-01-01T00:00:00Z"}`, version)
	for name, data := range map[string][]byte{
		"list":            []byte(version + "\n"),
		version + ".info": []byte(info),
		version + ".mod":  gomod,
	} {
		if err := os.WriteFile(filepath.Join(vdir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeModuleZip(t, filepath.Join(vdir, version+".zip"), root, modPath+"@"+version)

	// Any dependency the module gains is served from the local module cache,
	// which is itself in GOPROXY layout; still no network.
	out, err := exec.Command(gocmd, "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatalf("go env GOMODCACHE: %v", err)
	}
	localCache := filepath.Join(strings.TrimSpace(string(out)), "cache", "download")

	gobin := filepath.Join(tmp, "bin")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	install := exec.CommandContext(ctx, gocmd, "install", modPath+"/cmd/knoxcall@"+version)
	install.Dir = tmp // outside any module, as a user's shell would be
	install.Env = append(os.Environ(),
		"GOPROXY="+fileURL(filepath.Join(tmp, "proxy"))+","+fileURL(localCache),
		"GOSUMDB=off",
		"GOPRIVATE=", "GONOPROXY=", "GONOSUMDB=", "GOINSECURE=",
		"GOFLAGS=-modcacherw",
		"GOMODCACHE="+filepath.Join(tmp, "modcache"),
		"GOBIN="+gobin,
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"GO111MODULE=on",
	)
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("go install %s/cmd/knoxcall@%s: %v\n%s", modPath, version, err, out)
	}

	exe := "knoxcall"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	bi, err := buildinfo.ReadFile(filepath.Join(gobin, exe))
	if err != nil {
		t.Fatalf("read build info of the installed CLI: %v", err)
	}
	installed := defaultGODEBUG(bi)
	if v, _ := godebugValue(installed, "tlsmlkem"); v == "0" {
		t.Fatalf("`go install %s/cmd/knoxcall@latest` builds a CLI whose DefaultGODEBUG has tlsmlkem=0, so %s offers "+
			"only classical key exchange. A go.mod `godebug` line cannot fix this: go install pkg@version ignores it. "+
			"Use a //go:debug line in package main, or a go line of 1.24 or later.\ninstalled DefaultGODEBUG: %s",
			modPath, cliFactory, installed)
	}
	// The session test above ran under this test binary's default. It proves
	// the installed CLI only if the two agree.
	mine, _ := godebugValue(thisBinaryGODEBUG(), "tlsmlkem")
	if theirs, _ := godebugValue(installed, "tlsmlkem"); theirs != mine {
		t.Fatalf("the installed CLI has tlsmlkem=%q but this test binary has tlsmlkem=%q, so the handshake test does not describe the installed CLI\ninstalled DefaultGODEBUG: %s\ntest DefaultGODEBUG: %s",
			theirs, mine, installed, thisBinaryGODEBUG())
	}
}

// writeModuleZip writes the module zip the proxy serves: go.mod plus every
// non-test .go file, which is everything a build of the module reads (the
// module embeds no files). Nested modules, vendor and testdata are left out,
// as the go command's own zips leave them out.
func writeModuleZip(t *testing.T, dst, root, prefix string) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			switch d.Name() {
			case ".git", "vendor", "testdata", "dist":
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // a nested module is not part of this one
			}
			return nil
		}
		name := d.Name()
		if rel != "go.mod" && (!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go")) {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		w, err := zw.Create(prefix + "/" + filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		_, err = w.Write(src)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// fileURL turns a local directory into a file:// GOPROXY entry.
func fileURL(dir string) string {
	p := filepath.ToSlash(dir)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // a Windows drive path
	}
	return "file://" + p
}
