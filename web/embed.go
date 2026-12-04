package web

import "embed"

// Templates embeds all HTML templates into the compiled binary for single-binary deployment.
//
//go:embed templates/*.html
var Templates embed.FS
