package security

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// SniffBytes is the number of leading bytes inspected for MIME sniffing.
	SniffBytes = 512
	// MaxFilenameRunes caps the display filename length.
	MaxFilenameRunes = 128
	// DefaultTokenBytes produces a 16-character URL-safe base64 token (96 bits of entropy).
	DefaultTokenBytes = 12
)

var (
	ErrInvalidFilename   = errors.New("invalid filename")
	ErrPathTraversal     = errors.New("path traversal attempt detected")
	ErrDisallowedExt     = errors.New("file extension is not allowed")
	ErrDangerousInnerExt = errors.New("dangerous double extension is not allowed")
	ErrEmptyFile         = errors.New("uploaded file is empty")
	ErrMIMEMismatch      = errors.New("file content does not match its extension")
	ErrInvalidID         = errors.New("invalid share id")
)

type extPolicy struct {
	allowedDetectedMIMEs map[string]struct{}
	canonicalMIME        string
	isUTF8Text           bool
}

// Allowlist of safe upload extensions and the actual Magic-Byte MIME types permitted for each.
// Executable formats and active web content (e.g. .html, .js, .svg, .php, .sh) are intentionally excluded.
var allowedPolicies = map[string]extPolicy{
	".png": {
		allowedDetectedMIMEs: mimeSet("image/png"),
		canonicalMIME:        "image/png",
	},
	".jpg": {
		allowedDetectedMIMEs: mimeSet("image/jpeg"),
		canonicalMIME:        "image/jpeg",
	},
	".jpeg": {
		allowedDetectedMIMEs: mimeSet("image/jpeg"),
		canonicalMIME:        "image/jpeg",
	},
	".gif": {
		allowedDetectedMIMEs: mimeSet("image/gif"),
		canonicalMIME:        "image/gif",
	},
	".webp": {
		allowedDetectedMIMEs: mimeSet("image/webp"),
		canonicalMIME:        "image/webp",
	},
	".pdf": {
		allowedDetectedMIMEs: mimeSet("application/pdf"),
		canonicalMIME:        "application/pdf",
	},
	".zip": {
		allowedDetectedMIMEs: mimeSet("application/zip"),
		canonicalMIME:        "application/zip",
	},
	".gz": {
		allowedDetectedMIMEs: mimeSet("application/x-gzip", "application/gzip"),
		canonicalMIME:        "application/gzip",
	},
	".txt": {
		allowedDetectedMIMEs: mimeSet("text/plain"),
		canonicalMIME:        "text/plain; charset=utf-8",
		isUTF8Text:           true,
	},
	".md": {
		allowedDetectedMIMEs: mimeSet("text/plain"),
		canonicalMIME:        "text/markdown; charset=utf-8",
		isUTF8Text:           true,
	},
	".csv": {
		allowedDetectedMIMEs: mimeSet("text/plain"),
		canonicalMIME:        "text/csv; charset=utf-8",
		isUTF8Text:           true,
	},
	".json": {
		allowedDetectedMIMEs: mimeSet("text/plain"),
		canonicalMIME:        "application/json; charset=utf-8",
		isUTF8Text:           true,
	},
}

// Dangerous extensions blocked even as intermediate extensions (e.g. "shell.php.png").
var dangerousInnerExts = map[string]struct{}{
	"php": {}, "phtml": {}, "phar": {},
	"exe": {}, "dll": {}, "com": {}, "msi": {},
	"sh": {}, "bash": {}, "zsh": {}, "bat": {}, "cmd": {}, "ps1": {},
	"jsp": {}, "jspx": {}, "asp": {}, "aspx": {}, "cgi": {},
	"html": {}, "htm": {}, "xhtml": {}, "svg": {}, "js": {}, "mjs": {},
}

func mimeSet(values ...string) map[string]struct{} {
	s := make(map[string]struct{}, len(values))
	for _, v := range values {
		s[v] = struct{}{}
	}
	return s
}

// AllowedExtensions returns a sorted list of allowed file extensions for UI display.
func AllowedExtensions() []string {
	exts := make([]string, 0, len(allowedPolicies))
	for ext := range allowedPolicies {
		exts = append(exts, ext)
	}
	sort.Strings(exts)
	return exts
}

// ValidateAndSanitizeFilename checks for traversal, control chars, double extensions,
// and allowlisted extensions, returning a safe display filename and normalized lowercase extension.
// Note: The returned name is ONLY for metadata/Content-Disposition, never for disk storage.
func ValidateAndSanitizeFilename(raw string) (string, string, error) {
	if raw == "" {
		return "", "", ErrInvalidFilename
	}

	// Reject path separators, traversal sequences, null bytes, and drive letters upfront.
	if strings.ContainsAny(raw, "/\\:\x00") || strings.Contains(raw, "..") {
		return "", "", ErrPathTraversal
	}

	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", "", ErrInvalidFilename
		}
	}

	cleaned := strings.TrimSpace(raw)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".") {
		return "", "", ErrInvalidFilename
	}

	// Guard against multi-dot double extension tricks (e.g. "payload.php.png").
	parts := strings.Split(cleaned, ".")
	if len(parts) < 2 {
		return "", "", ErrDisallowedExt
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if _, dangerous := dangerousInnerExts[strings.ToLower(mid)]; dangerous {
			return "", "", fmt.Errorf("%w: .%s", ErrDangerousInnerExt, strings.ToLower(mid))
		}
	}

	ext := strings.ToLower("." + parts[len(parts)-1])
	if _, ok := allowedPolicies[ext]; !ok {
		return "", "", fmt.Errorf("%w: %s", ErrDisallowedExt, ext)
	}

	// Cap display filename length while keeping the extension intact.
	if utf8.RuneCountInString(cleaned) > MaxFilenameRunes {
		stem := strings.TrimSuffix(cleaned, cleaned[len(cleaned)-len(ext):])
		stemRunes := []rune(stem)
		maxStem := MaxFilenameRunes - len([]rune(ext))
		if maxStem < 1 {
			maxStem = 1
		}
		if len(stemRunes) > maxStem {
			stemRunes = stemRunes[:maxStem]
		}
		cleaned = string(stemRunes) + ext
	}

	return cleaned, ext, nil
}

// ValidateContent inspects leading file bytes (Magic Bytes) via http.DetectContentType
// rather than trusting client-supplied Content-Type headers, verifying that the real
// content matches the allowlisted policy for ext.
func ValidateContent(ext string, head []byte) (string, error) {
	if len(head) == 0 {
		return "", ErrEmptyFile
	}

	policy, ok := allowedPolicies[strings.ToLower(ext)]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrDisallowedExt, ext)
	}

	// Inspect at most SniffBytes bytes.
	sample := head
	potentiallyTruncated := len(head) >= SniffBytes
	if len(sample) > SniffBytes {
		sample = sample[:SniffBytes]
	}

	rawDetected := http.DetectContentType(sample)
	mediaType, _, err := mime.ParseMediaType(rawDetected)
	if err != nil {
		return "", fmt.Errorf("%w: could not parse detected MIME (%s)", ErrMIMEMismatch, rawDetected)
	}
	mediaType = strings.ToLower(mediaType)

	if _, allowed := policy.allowedDetectedMIMEs[mediaType]; !allowed {
		return "", fmt.Errorf("%w: extension %s does not match detected content type %s", ErrMIMEMismatch, ext, mediaType)
	}

	if policy.isUTF8Text {
		if bytes.IndexByte(sample, 0x00) >= 0 {
			return "", fmt.Errorf("%w: binary null byte found in text file", ErrMIMEMismatch)
		}
		checkSlice := sample
		if potentiallyTruncated {
			checkSlice = trimIncompleteTrailingUTF8(sample)
		}
		if !utf8.Valid(checkSlice) {
			return "", fmt.Errorf("%w: file is not valid UTF-8 text", ErrMIMEMismatch)
		}
	}

	return policy.canonicalMIME, nil
}

// trimIncompleteTrailingUTF8 strips up to 3 trailing bytes if a 512-byte buffer cut through
// the middle of a multi-byte UTF-8 rune (such as Korean Hangul).
func trimIncompleteTrailingUTF8(b []byte) []byte {
	for i := 0; i < 3 && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

// SafeJoin joins baseDir and relPath and verifies the resolved absolute path
// stays strictly inside baseDir, preventing directory traversal attacks.
func SafeJoin(baseDir, relPath string) (string, error) {
	if baseDir == "" || relPath == "" {
		return "", ErrPathTraversal
	}
	if strings.ContainsRune(relPath, '\x00') || filepath.IsAbs(relPath) {
		return "", ErrPathTraversal
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("resolve base dir: %w", err)
	}

	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}

	target := filepath.Join(absBase, cleanRel)
	rel, err := filepath.Rel(absBase, target)
	if err != nil {
		return "", ErrPathTraversal
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}

	return target, nil
}

// GenerateToken returns a cryptographically random URL-safe identifier.
func GenerateToken(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = DefaultTokenBytes
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidateID strictly verifies that a share ID contains only URL-safe base64 characters.
func ValidateID(id string) error {
	if len(id) < 12 || len(id) > 64 {
		return ErrInvalidID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return ErrInvalidID
		}
	}
	return nil
}
