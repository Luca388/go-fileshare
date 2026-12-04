package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Luca388/go-fileshare/internal/config"
	"github.com/Luca388/go-fileshare/internal/model"
	"github.com/Luca388/go-fileshare/internal/security"
	"github.com/Luca388/go-fileshare/internal/storage"
	"github.com/Luca388/go-fileshare/web"
)

// Handler bundles HTTP handlers, templates, configuration, and storage dependencies.
type Handler struct {
	cfg             config.Config
	store           storage.Store
	uploadLimiter   *security.RateLimiter
	downloadLimiter *security.RateLimiter
	egress          *security.EgressTracker
	logger          *slog.Logger
	indexTPL        *template.Template
	resTPL          *template.Template
}

// New constructs a Handler with embedded HTML templates.
func New(cfg config.Config, store storage.Store, logger *slog.Logger) (*Handler, error) {
	indexTPL, err := template.ParseFS(web.Templates, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse index template: %w", err)
	}
	resTPL, err := template.ParseFS(web.Templates, "templates/result.html")
	if err != nil {
		return nil, fmt.Errorf("parse result template: %w", err)
	}

	return &Handler{
		cfg:             cfg,
		store:           store,
		uploadLimiter:   security.NewRateLimiter(cfg.RateLimitPerMin),
		downloadLimiter: security.NewRateLimiter(cfg.DownloadRateLimitPerMin),
		egress:          security.NewEgressTracker(cfg.DailyEgressBytes),
		logger:          logger,
		indexTPL:        indexTPL,
		resTPL:          resTPL,
	}, nil
}

// Routes builds the application http.Handler with Go 1.22+ method/pattern routing and middleware.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()

	uploadLimit := func(fn http.HandlerFunc) http.Handler {
		return RateLimit(h.uploadLimiter, h.cfg.TrustProxy, fn)
	}
	downloadLimit := func(fn http.HandlerFunc) http.Handler {
		return RateLimit(h.downloadLimiter, h.cfg.TrustProxy, fn)
	}

	mux.HandleFunc("GET /{$}", h.handleIndex)
	mux.Handle("POST /upload", uploadLimit(h.handleMultipartUpload))
	mux.Handle("PUT /upload/{filename}", uploadLimit(h.handleRawUpload))
	mux.Handle("GET /f/{id}", downloadLimit(h.handleDownload))
	mux.Handle("HEAD /f/{id}", downloadLimit(h.handleHeadFile))
	mux.HandleFunc("GET /f/{id}/info", h.handleFileInfo)
	mux.HandleFunc("GET /health", h.handleHealth)

	return Recover(h.logger, Logging(h.logger, SecurityHeaders(mux)))
}

type indexPageData struct {
	BaseURL     string
	MaxUploadMB int64
	TTLHours    int
	AllowedExts []string
}

type uploadResponse struct {
	ID           string    `json:"id"`
	Filename     string    `json:"filename"`
	MIMEType     string    `json:"mime_type"`
	Size         int64     `json:"size"`
	SHA256       string    `json:"sha256"`
	URL          string    `json:"url"`
	ExpiresAt    time.Time `json:"expires_at"`
	CurlDownload string    `json:"curl_download"`
}

type resultPageData struct {
	Error        string
	Filename     string
	MIMEType     string
	Size         int64
	URL          string
	CurlDownload string
}

func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	data := indexPageData{
		BaseURL:     h.resolveBaseURL(r),
		MaxUploadMB: h.cfg.MaxUploadBytes >> 20,
		TTLHours:    int(h.cfg.FileTTL.Hours()),
		AllowedExts: security.AllowedExtensions(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := h.indexTPL.Execute(w, data); err != nil {
		h.logger.Error("render index template", "err", err)
	}
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// handleMultipartUpload handles both Web UI form uploads and `curl -F "file=@..."` uploads.
func (h *Handler) handleMultipartUpload(w http.ResponseWriter, r *http.Request) {
	// Enforce hard request body ceiling before reading multipart data.
	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxUploadBytes+(1<<20))

	mr, err := r.MultipartReader()
	if err != nil {
		h.respondUploadError(w, r, http.StatusBadRequest, "expected multipart/form-data upload with field 'file'")
		return
	}

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			h.respondUploadError(w, r, http.StatusBadRequest, "missing 'file' field in multipart form")
			return
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				h.respondUploadError(w, r, http.StatusRequestEntityTooLarge, fmt.Sprintf("file exceeds maximum size of %d MB", h.cfg.MaxUploadBytes>>20))
				return
			}
			h.respondUploadError(w, r, http.StatusBadRequest, "failed to read multipart upload")
			return
		}

		if part.FormName() != "file" {
			_ = part.Close()
			continue
		}

		// Inspect the raw Content-Disposition filename parameter before stdlib strips directory paths,
		// so explicit path traversal payloads (e.g. "../../evil.txt") are actively rejected.
		rawFilename := extractRawFilename(part.Header.Get("Content-Disposition"), part.FileName())

		meta, saveErr := h.store.Save(r.Context(), rawFilename, part, h.cfg.MaxUploadBytes)
		_ = part.Close()
		if saveErr != nil {
			status, msg := mapUploadError(saveErr, h.cfg.MaxUploadBytes)
			h.respondUploadError(w, r, status, msg)
			return
		}

		h.respondUploadSuccess(w, r, meta, false)
		return
	}
}

// handleRawUpload supports `curl -T example.png <BASE_URL>/upload/example.png`.
func (h *Handler) handleRawUpload(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxUploadBytes+1024)

	meta, err := h.store.Save(r.Context(), filename, r.Body, h.cfg.MaxUploadBytes)
	if err != nil {
		status, msg := mapUploadError(err, h.cfg.MaxUploadBytes)
		h.respondUploadError(w, r, status, msg)
		return
	}

	// PUT uploads default to plain-text URL output for quick CLI piping unless JSON is requested.
	preferPlain := !strings.Contains(r.Header.Get("Accept"), "application/json")
	h.respondUploadSuccess(w, r, meta, preferPlain)
}

func (h *Handler) handleDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	// Check metadata and reserve daily outbound egress budget before opening/streaming.
	statMeta, err := h.store.Stat(id)
	if err != nil {
		h.respondFileLookupError(w, r, err)
		return
	}
	if !h.egress.Reserve(statMeta.Size) {
		writeError(w, r, http.StatusServiceUnavailable, "daily outbound bandwidth limit reached; please try again tomorrow")
		return
	}

	meta, rc, err := h.store.Open(id)
	if err != nil {
		h.egress.Release(statMeta.Size)
		h.respondFileLookupError(w, r, err)
		return
	}
	defer rc.Close()

	setDownloadHeaders(w, meta)
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, rc); err != nil {
		h.logger.Warn("stream download interrupted", "id", id, "err", err)
	}
}

func (h *Handler) handleHeadFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := h.store.Stat(id)
	if err != nil {
		h.respondFileLookupError(w, r, err)
		return
	}

	setDownloadHeaders(w, meta)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handleFileInfo(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	meta, err := h.store.Stat(id)
	if err != nil {
		h.respondFileLookupError(w, r, err)
		return
	}

	shareURL := h.resolveBaseURL(r) + "/f/" + meta.ID
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         meta.ID,
		"filename":   meta.OriginalName,
		"mime_type":  meta.MIMEType,
		"size":       meta.Size,
		"sha256":     meta.SHA256,
		"downloads":  meta.Downloads,
		"created_at": meta.CreatedAt,
		"expires_at": meta.ExpiresAt,
		"url":        shareURL,
	})
}

func setDownloadHeaders(w http.ResponseWriter, meta model.FileMeta) {
	disposition := formatContentDisposition(meta.OriginalName)

	w.Header().Set("Content-Type", meta.MIMEType)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("ETag", `"`+meta.SHA256+`"`)
}

// formatContentDisposition builds an RFC 6266 attachment header with both an ASCII fallback
// filename (for CLI clients like `curl -O -J`) and UTF-8 filename* (for modern browsers).
func formatContentDisposition(originalName string) string {
	isASCII := true
	for i := 0; i < len(originalName); i++ {
		if originalName[i] < 0x20 || originalName[i] > 0x7e {
			isASCII = false
			break
		}
	}
	if isASCII {
		if d := mime.FormatMediaType("attachment", map[string]string{"filename": originalName}); d != "" {
			return d
		}
		return `attachment; filename="download"`
	}

	ext := filepath.Ext(originalName)
	stem := strings.TrimSuffix(originalName, ext)
	var b strings.Builder
	for _, r := range stem {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	asciiFallback := strings.Trim(b.String(), "_")
	if asciiFallback == "" {
		asciiFallback = "download"
	}
	asciiFallback += ext

	encodedUTF8 := strings.ReplaceAll(url.QueryEscape(originalName), "+", "%20")
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiFallback, encodedUTF8)
}

func (h *Handler) respondUploadSuccess(w http.ResponseWriter, r *http.Request, meta model.FileMeta, preferPlain bool) {
	shareURL := h.resolveBaseURL(r) + "/f/" + meta.ID
	resp := uploadResponse{
		ID:           meta.ID,
		Filename:     meta.OriginalName,
		MIMEType:     meta.MIMEType,
		Size:         meta.Size,
		SHA256:       meta.SHA256,
		URL:          shareURL,
		ExpiresAt:    meta.ExpiresAt,
		CurlDownload: fmt.Sprintf("curl -O -J %s", shareURL),
	}

	accept := r.Header.Get("Accept")
	if wantsHTML(accept) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = h.resTPL.Execute(w, resultPageData{
			Filename:     resp.Filename,
			MIMEType:     resp.MIMEType,
			Size:         resp.Size,
			URL:          resp.URL,
			CurlDownload: resp.CurlDownload,
		})
		return
	}

	if preferPlain || strings.Contains(accept, "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, shareURL+"\n")
		return
	}

	writeJSON(w, http.StatusCreated, resp)
}

func (h *Handler) respondUploadError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsHTML(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = h.resTPL.Execute(w, resultPageData{Error: msg})
		return
	}
	writeError(w, r, status, msg)
}

func (h *Handler) respondFileLookupError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, storage.ErrExpired):
		writeError(w, r, http.StatusGone, "this share link has expired")
	case errors.Is(err, storage.ErrDownloadLimitReached):
		writeError(w, r, http.StatusGone, "download limit reached for this share link")
	case errors.Is(err, storage.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "file not found")
	default:
		h.logger.Error("file lookup error", "err", err)
		writeError(w, r, http.StatusInternalServerError, "internal server error")
	}
}

func (h *Handler) resolveBaseURL(r *http.Request) string {
	if h.cfg.BaseURL != "" {
		return h.cfg.BaseURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if h.cfg.TrustProxy {
		if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "https" || proto == "http" {
			scheme = proto
		}
	}
	host := r.Host
	if host == "" {
		host = "localhost:" + h.cfg.Port
	}
	return scheme + "://" + host
}

func extractRawFilename(contentDisposition, fallback string) string {
	if contentDisposition != "" {
		if _, params, err := mime.ParseMediaType(contentDisposition); err == nil {
			if raw, ok := params["filename"]; ok && raw != "" {
				return raw
			}
		}
	}
	return fallback
}

func mapUploadError(err error, maxBytes int64) (int, string) {
	var maxErr *http.MaxBytesError
	switch {
	case errors.Is(err, storage.ErrFileTooLarge), errors.As(err, &maxErr):
		return http.StatusRequestEntityTooLarge, fmt.Sprintf("file exceeds maximum allowed size (%d MB)", maxBytes>>20)
	case errors.Is(err, storage.ErrStorageQuotaExceeded):
		return http.StatusInsufficientStorage, "server storage quota exceeded; please try again later"
	case errors.Is(err, security.ErrPathTraversal):
		return http.StatusBadRequest, "invalid filename: path traversal or path separators are not allowed"
	case errors.Is(err, security.ErrInvalidFilename), errors.Is(err, security.ErrEmptyFile):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, security.ErrDisallowedExt), errors.Is(err, security.ErrDangerousInnerExt), errors.Is(err, security.ErrMIMEMismatch):
		return http.StatusUnsupportedMediaType, err.Error()
	default:
		return http.StatusInternalServerError, "failed to store uploaded file"
	}
}

func wantsHTML(accept string) bool {
	return strings.Contains(accept, "text/html") && !strings.Contains(accept, "application/json")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.Contains(r.Header.Get("Accept"), "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "error: "+msg+"\n")
		return
	}
	writeJSON(w, status, map[string]string{"error": msg})
}
