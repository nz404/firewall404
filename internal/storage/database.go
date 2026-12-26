package storage

import (
	"database/sql"
	_ "embed"
	"net/url"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var Schema string

const Version = 5

// URI encodes literal file names, including '?' and '#', separately from options.
func URI(path, mode string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	uri := url.URL{Scheme: "file", Path: p}
	params := url.Values{"mode": {mode}, "_pragma": {"foreign_keys(ON)", "trusted_schema(OFF)", "busy_timeout(5000)", "synchronous(FULL)"}}
	uri.RawQuery = params.Encode()
	return uri.String(), nil
}

func Open(path string) (*sql.DB, error) {
	uri, err := URI(path, "rwc")
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
