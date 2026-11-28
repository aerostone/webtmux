package server

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerostone/webtmux/internal/config"
)

// uploadFixture builds an authenticated request helper for upload handler tests.
type uploadFixture struct {
	t        *testing.T
	handler  http.Handler
	cookies  []*http.Cookie
	root     string
	outside  string
}

func newUploadFixture(t *testing.T) *uploadFixture {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cfg := &config.Config{
		ListenAddr:       ":0",
		AuthPass:         "test",
		MaxLoginAttempts: 5,
		LoginWindowSec:   300,
		LoginLockoutSec:  900,
		FileRoots:        []string{root},
	}
	handler := New(cfg).Handler

	// Password login so the upload path passes LoginRequired.
	loginReq := httptest.NewRequest(http.MethodPost, "/api/login",
		strings.NewReader(`{"password":"test"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginW := httptest.NewRecorder()
	handler.ServeHTTP(loginW, loginReq)
	if loginW.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginW.Code, loginW.Body.String())
	}

	return &uploadFixture{
		t:       t,
		handler: handler,
		cookies: loginW.Result().Cookies(),
		root:    root,
		outside: outside,
	}
}

// upload posts one file into destDir and returns the recorder.
func (f *uploadFixture) upload(destDir, filename, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField("path", destDir); err != nil {
		f.t.Fatalf("write field: %v", err)
	}
	fw, err := mw.CreateFormFile("files", filename)
	if err != nil {
		f.t.Fatalf("create form file: %v", err)
	}
	if _, err := fw.Write([]byte(body)); err != nil {
		f.t.Fatalf("write body: %v", err)
	}
	if err := mw.Close(); err != nil {
		f.t.Fatalf("close writer: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/files?action=upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for _, c := range f.cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

// TestUploadRejectsSymlinkEscape is a regression test: uploading into a
// subdirectory that is a symlink pointing outside the allowed root must not
// write through the link. validatePath again catches this because it resolves
// the full destination path, not just the caller-supplied directory.
func TestUploadRejectsSymlinkEscape(t *testing.T) {
	f := newUploadFixture(t)
	// root/evil -> outside. The symlink sits inside the root, so a check that
	// only resolves destDir=root would look safe.
	if err := os.Symlink(f.outside, filepath.Join(f.root, "evil")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	w := f.upload(filepath.Join(f.root, "evil"), "pwned.txt", "pwned")

	if w.Code == http.StatusOK {
		t.Fatalf("upload through escaping symlink succeeded, want rejection (body=%s)", w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(f.outside, "pwned.txt")); err == nil {
		t.Fatal("wrote through escaping symlink outside the allowed root")
	}
}

// TestUploadRejectsSymlinkTargetFile covers the destination file itself
// already existing as a symlink pointing outside the root.
func TestUploadRejectsSymlinkTargetFile(t *testing.T) {
	f := newUploadFixture(t)
	target := filepath.Join(f.outside, "victim.txt")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatalf("seed victim: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(f.root, "victim.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	w := f.upload(f.root, "victim.txt", "pwned")

	if w.Code == http.StatusOK {
		t.Fatalf("upload overwrote symlinked file, want rejection (body=%s)", w.Body.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read victim: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("file outside root was modified: %q", string(got))
	}
}

// TestUploadRejectsTraversalFilename ensures a raw traversal filename is
// flattened to its base name instead of escaping the root.
func TestUploadRejectsTraversalFilename(t *testing.T) {
	f := newUploadFixture(t)
	w := f.upload(f.root, "../../escape.txt", "pwned")
	if w.Code != http.StatusOK {
		t.Fatalf("expected sanitized upload to succeed, got %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.root), "escape.txt")); err == nil {
		t.Fatal("traversal filename escaped the allowed root")
	}
	if _, err := os.Stat(filepath.Join(f.root, "escape.txt")); err != nil {
		t.Fatalf("sanitized upload missing inside root: %v", err)
	}
}

// TestUploadNormalStillWorks keeps the fix from over-blocking legitimate
// uploads into an allowed root.
func TestUploadNormalStillWorks(t *testing.T) {
	f := newUploadFixture(t)
	w := f.upload(f.root, "hello.txt", "hi")

	if w.Code != http.StatusOK {
		t.Fatalf("normal upload failed: %d %s", w.Code, w.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(f.root, "hello.txt"))
	if err != nil {
		t.Fatalf("read uploaded: %v", err)
	}
	if string(got) != "hi" {
		t.Fatalf("uploaded content = %q, want %q", string(got), "hi")
	}
	if !strings.Contains(w.Body.String(), "hello.txt") {
		t.Fatalf("response missing filename: %s", w.Body.String())
	}
}
