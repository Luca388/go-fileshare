package handler_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Luca388/go-fileshare/internal/config"
	"github.com/Luca388/go-fileshare/internal/handler"
	"github.com/Luca388/go-fileshare/internal/storage"
)

func setupTestHandler(t *testing.T, maxBytes int64) http.Handler {
	t.Helper()
	store, err := storage.NewLocalStore(t.TempDir(), time.Hour)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := config.Config{
		Port:            "8080",
		MaxUploadBytes:  maxBytes,
		FileTTL:         time.Hour,
		RateLimitPerMin: 100,
		TrustProxy:      true,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, err := handler.New(cfg, store, logger)
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}
	return h.Routes()
}

func doRequest(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func makeMultipartRequest(t *testing.T, target, field, filename string, content []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func TestIndexAndHealth(t *testing.T) {
	h := setupTestHandler(t, 1<<20)

	rec := doRequest(h, httptest.NewRequest(http.MethodGet, "http://example.test/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "curl -F") {
		t.Errorf("expected curl instructions in index page")
	}

	hRec := doRequest(h, httptest.NewRequest(http.MethodGet, "http://example.test/health", nil))
	if hRec.Code != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", hRec.Code)
	}
}

func TestMultipartUploadAndSecureDownload(t *testing.T) {
	h := setupTestHandler(t, 1<<20)
	pngPayload := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d, 'I', 'H', 'D', 'R'}

	req := makeMultipartRequest(t, "http://example.test/upload", "file", "diagram.png", pngPayload)
	rec := doRequest(h, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /upload status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var uploaded struct {
		ID       string `json:"id"`
		Filename string `json:"filename"`
		MIMEType string `json:"mime_type"`
		URL      string `json:"url"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&uploaded); err != nil {
		t.Fatalf("decode upload json: %v", err)
	}
	if uploaded.Filename != "diagram.png" || uploaded.MIMEType != "image/png" {
		t.Fatalf("unexpected upload response: %+v", uploaded)
	}
	if uploaded.URL != "http://example.test/f/"+uploaded.ID {
		t.Fatalf("unexpected share url: %q", uploaded.URL)
	}

	// Download using generated share URL.
	dlRec := doRequest(h, httptest.NewRequest(http.MethodGet, uploaded.URL, nil))
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET download status = %d, want 200", dlRec.Code)
	}
	if got := dlRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := dlRec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "sandbox") {
		t.Errorf("Content-Security-Policy = %q, want sandbox", got)
	}
	if got := dlRec.Header().Get("Content-Disposition"); !strings.Contains(got, "attachment") {
		t.Errorf("Content-Disposition = %q, want attachment", got)
	}
	if !bytes.Equal(dlRec.Body.Bytes(), pngPayload) {
		t.Errorf("downloaded bytes mismatch")
	}

	// Verify /info reflects 1 download.
	infoRec := doRequest(h, httptest.NewRequest(http.MethodGet, uploaded.URL+"/info", nil))
	if infoRec.Code != http.StatusOK {
		t.Fatalf("GET /info status = %d, want 200", infoRec.Code)
	}
	var info struct {
		Downloads int64 `json:"downloads"`
	}
	_ = json.NewDecoder(infoRec.Body).Decode(&info)
	if info.Downloads != 1 {
		t.Errorf("info.Downloads = %d, want 1", info.Downloads)
	}
}

func TestPutUploadCurlStyle(t *testing.T) {
	h := setupTestHandler(t, 1<<20)
	content := []byte("curl -T style upload test\n")

	req := httptest.NewRequest(http.MethodPut, "http://example.test/upload/hello.txt", bytes.NewReader(content))
	rec := doRequest(h, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT status = %d, body = %s", rec.Code, rec.Body.String())
	}

	shareURL := strings.TrimSpace(rec.Body.String())
	if !strings.HasPrefix(shareURL, "http://example.test/f/") {
		t.Fatalf("unexpected share URL: %q", shareURL)
	}

	dlRec := doRequest(h, httptest.NewRequest(http.MethodGet, shareURL, nil))
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200", shareURL, dlRec.Code)
	}
	if !bytes.Equal(dlRec.Body.Bytes(), content) {
		t.Errorf("got %q, want %q", dlRec.Body.String(), content)
	}
}

func TestSecurityRejections(t *testing.T) {
	h := setupTestHandler(t, 256) // 256-byte limit for size test

	// 1. Path traversal in multipart filename
	req := makeMultipartRequest(t, "http://example.test/upload", "file", "../../etc/passwd.txt", []byte("hi"))
	if rec := doRequest(h, req); rec.Code != http.StatusBadRequest {
		t.Errorf("traversal status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}

	// 2. Spoofed MIME (HTML disguised as .png)
	req = makeMultipartRequest(t, "http://example.test/upload", "file", "xss.png", []byte("<html><script>alert(1)</script></html>"))
	if rec := doRequest(h, req); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("MIME spoof status = %d, want 415 (body=%s)", rec.Code, rec.Body.String())
	}

	// 3. Disallowed SVG extension
	req = makeMultipartRequest(t, "http://example.test/upload", "file", "icon.svg", []byte("<svg onload=alert(1)></svg>"))
	if rec := doRequest(h, req); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("svg status = %d, want 415", rec.Code)
	}

	// 4. Oversized file (>256 bytes)
	req = makeMultipartRequest(t, "http://example.test/upload", "file", "big.txt", bytes.Repeat([]byte("A"), 500))
	if rec := doRequest(h, req); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized status = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
	}

	// 5. Path traversal attempt on download ID
	dlRec := doRequest(h, httptest.NewRequest(http.MethodGet, "http://example.test/f/..%2F..%2Fetc%2Fpasswd", nil))
	if dlRec.Code != http.StatusNotFound {
		t.Errorf("traversal download status = %d, want 404", dlRec.Code)
	}
}

func TestKoreanFilenameDispositionAndHTMLFormFallback(t *testing.T) {
	h := setupTestHandler(t, 1<<20)

	// Upload Korean filename via HTML form (Accept: text/html)
	req := makeMultipartRequest(t, "http://example.test/upload", "file", "과제_보고서.txt", []byte("한글 본문\n"))
	req.Header.Set("Accept", "text/html")
	rec := doRequest(h, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("HTML form upload status = %d, want 201", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected text/html response, got %q", rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), "과제_보고서.txt") {
		t.Errorf("expected filename in result HTML")
	}

	// Upload Korean filename via JSON API and check RFC 6266 Content-Disposition on download
	req2 := makeMultipartRequest(t, "http://example.test/upload", "file", "hello_한글.txt", []byte("테스트\n"))
	rec2 := doRequest(h, req2)
	var uploaded struct {
		URL string `json:"url"`
	}
	_ = json.NewDecoder(rec2.Body).Decode(&uploaded)

	dlRec := doRequest(h, httptest.NewRequest(http.MethodGet, uploaded.URL, nil))
	cd := dlRec.Header().Get("Content-Disposition")
	if !strings.Contains(cd, `filename="hello.txt"`) || !strings.Contains(cd, `filename*=UTF-8''hello_`) {
		t.Errorf("Content-Disposition = %q, expected both ASCII fallback and UTF-8 filename*", cd)
	}
}
