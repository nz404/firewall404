// Package webui holds the static assets shared by the web binary and its tests.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed public
var assets embed.FS

func Assets() fs.FS {
	files, err := fs.Sub(assets, "public")
	if err != nil {
		panic(err)
	}
	return files
}
