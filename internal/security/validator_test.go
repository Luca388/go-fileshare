package security

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAndSanitizeFilename(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantExt string
		wantErr error
	}{
		{name: "valid png", input: "photo.png", wantExt: ".png"},
		{name: "uppercase extension normalized", input: "REPORT.PDF", wantExt: ".pdf"},
		{name: "korean utf8 filename", input: "백엔드_과제_정리.md", wantExt: ".md"},
		{name: "benign multiple dots", input: "archive.v1.2.zip", wantExt: ".zip"},
		{name: "empty filename", input: "", wantErr: ErrInvalidFilename},
		{name: "hidden dotfile", input: ".env", wantErr: ErrInvalidFilename},
		{name: "parent traversal unix", input: "../../etc/passwd.txt", wantErr: ErrPathTraversal},
		{name: "slash in filename", input: "dir/file.png", wantErr: ErrPathTraversal},
		{name: "backslash traversal windows", input: `..\..\evil.txt`, wantErr: ErrPathTraversal},
		{name: "null byte injection", input: "shell.php\x00.png", wantErr: ErrPathTraversal},
		{name: "control character", input: "bad\r\nname.txt", wantErr: ErrInvalidFilename},
		{name: "disallowed html", input: "index.html", wantErr: ErrDisallowedExt},
		{name: "disallowed svg xss", input: "logo.svg", wantErr: ErrDisallowedExt},
		{name: "disallowed shell script", input: "run.sh", wantErr: ErrDisallowedExt},
		{name: "disallowed php", input: "webshell.php", wantErr: ErrDisallowedExt},
		{name: "no extension", input: "README", wantErr: ErrDisallowedExt},
		{name: "double extension php", input: "shell.php.png", wantErr: ErrDangerousInnerExt},
		{name: "double extension html", input: "exploit.html.txt", wantErr: ErrDangerousInnerExt},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotName, gotExt, err := ValidateAndSanitizeFilename(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("input %q: got err %v, want %v", tc.input, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("input %q: unexpected err: %v", tc.input, err)
			}
			if gotExt != tc.wantExt {
				t.Errorf("input %q: got ext %q, want %q", tc.input, gotExt, tc.wantExt)
			}
			if gotName == "" {
				t.Errorf("input %q: expected non-empty sanitized name", tc.input)
			}
		})
	}
}

func TestValidateContent(t *testing.T) {
	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0x0d}
	jpgMagic := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}
	pdfMagic := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
	zipMagic := []byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}
	htmlPayload := []byte("<!DOCTYPE html><html><script>alert(1)</script></html>")
	elfBinary := []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00}
	koreanLong := []byte(strings.Repeat("안녕하세요 고랭 파일공유 서버 테스트입니다. ", 30))

	tests := []struct {
		name     string
		ext      string
		content  []byte
		wantMIME string
		wantErr  error
	}{
		{name: "valid png", ext: ".png", content: pngMagic, wantMIME: "image/png"},
		{name: "valid jpg", ext: ".jpg", content: jpgMagic, wantMIME: "image/jpeg"},
		{name: "valid pdf", ext: ".pdf", content: pdfMagic, wantMIME: "application/pdf"},
		{name: "valid zip", ext: ".zip", content: zipMagic, wantMIME: "application/zip"},
		{name: "valid plain txt", ext: ".txt", content: []byte("hello world\n"), wantMIME: "text/plain; charset=utf-8"},
		{name: "valid json", ext: ".json", content: []byte(`{"ok":true}`), wantMIME: "application/json; charset=utf-8"},
		{name: "valid korean utf8 sliced at 512B", ext: ".txt", content: koreanLong[:512], wantMIME: "text/plain; charset=utf-8"},
		{name: "empty content rejected", ext: ".txt", content: nil, wantErr: ErrEmptyFile},
		{name: "html spoofed as png", ext: ".png", content: htmlPayload, wantErr: ErrMIMEMismatch},
		{name: "html spoofed as txt", ext: ".txt", content: htmlPayload, wantErr: ErrMIMEMismatch},
		{name: "elf binary spoofed as jpg", ext: ".jpg", content: elfBinary, wantErr: ErrMIMEMismatch},
		{name: "pdf spoofed as png", ext: ".png", content: pdfMagic, wantErr: ErrMIMEMismatch},
		{name: "null bytes in txt", ext: ".txt", content: []byte("hello\x00world"), wantErr: ErrMIMEMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateContent(tc.ext, tc.content)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.wantMIME {
				t.Errorf("got MIME %q, want %q", got, tc.wantMIME)
			}
		})
	}
}

func TestSafeJoin(t *testing.T) {
	base := t.TempDir()

	okPath, err := SafeJoin(base, "blobs/abc123.bin")
	if err != nil {
		t.Fatalf("expected valid join, got err: %v", err)
	}
	if !strings.HasPrefix(okPath, base+string(filepath.Separator)) {
		t.Fatalf("resolved path %q is outside base %q", okPath, base)
	}

	badInputs := []string{
		"",
		".",
		"..",
		"../secret.txt",
		"blobs/../../etc/passwd",
		"/etc/passwd",
		"foo\x00bar",
	}
	for _, bad := range badInputs {
		if _, err := SafeJoin(base, bad); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("SafeJoin(%q): got err %v, want ErrPathTraversal", bad, err)
		}
	}
}

func TestGenerateTokenAndValidateID(t *testing.T) {
	id, err := GenerateToken(DefaultTokenBytes)
	if err != nil {
		t.Fatalf("GenerateToken error: %v", err)
	}
	if err := ValidateID(id); err != nil {
		t.Fatalf("ValidateID(%q) error: %v", id, err)
	}

	badIDs := []string{"", "short", "../etc/passwd", "abc/def123456789", "abc def 12345678"}
	for _, bad := range badIDs {
		if err := ValidateID(bad); !errors.Is(err, ErrInvalidID) {
			t.Errorf("ValidateID(%q): got %v, want ErrInvalidID", bad, err)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2)
	if !rl.Allow("1.2.3.4") {
		t.Fatal("1st request should be allowed")
	}
	if !rl.Allow("1.2.3.4") {
		t.Fatal("2nd request should be allowed")
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("3rd immediate request should be rate limited")
	}
	if !rl.Allow("5.6.7.8") {
		t.Fatal("different IP should still be allowed")
	}
}

func TestEgressTracker(t *testing.T) {
	et := NewEgressTracker(100)
	if !et.Reserve(60) {
		t.Fatal("expected first 60 bytes to succeed")
	}
	if et.Reserve(50) {
		t.Fatal("expected exceeding 100 bytes to be rejected")
	}
	et.Release(20)
	if !et.Reserve(50) {
		t.Fatal("expected 50 bytes to succeed after releasing 20")
	}
	used, limit := et.Stats()
	if used != 90 || limit != 100 {
		t.Fatalf("Stats() = (%d, %d), want (90, 100)", used, limit)
	}
}
