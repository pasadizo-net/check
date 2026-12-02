// Package web embeds the page, so the backend can serve it itself
// (http.serve_page). config.js is not embedded: the backend writes it per
// request, pointing the page at the origin it was loaded from.
package web

import "embed"

// Files is the page without its tests and without config.js.
//
//go:embed index.html styles.css assets js
var Files embed.FS
