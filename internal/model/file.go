package model

import "time"

// FileMeta stores metadata for an uploaded file.
// StoredName is always a server-generated random filename, never user input.
type FileMeta struct {
	ID           string    `json:"id"`
	OriginalName string    `json:"original_name"`
	StoredName   string    `json:"stored_name"`
	MIMEType     string    `json:"mime_type"`
	Size         int64     `json:"size"`
	SHA256       string    `json:"sha256"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Downloads    int64     `json:"downloads"`
}

// IsExpired reports whether the file has passed its expiration time.
func (m FileMeta) IsExpired(now time.Time) bool {
	return !m.ExpiresAt.IsZero() && now.After(m.ExpiresAt)
}
