// Package migration imports an offline installation into a new private directory.
// Run never changes services or kernel state. Retire is a separate Linux command.
package migration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"firewall404/internal/storage"
)

type Report struct {
	counts
	Schema    int    `json:"schema_to"`
	Revision  string `json:"revision"`
	Backend   string `json:"backend"`
	Enabled   int    `json:"enabled"`
	Published bool   `json:"published"`
}

// Never follow a symlink to a different host file when reading a snapshot.
func regular(root, name string) (string, error) {
	if !filepath.IsLocal(name) {
		return "", errors.New("path sumber tidak lokal")
	}
	p := root
	for _, part := range strings.Split(filepath.FromSlash(name), string(filepath.Separator)) {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("symlink sumber ditolak")
		}
	}
	info, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("sumber wajib file biasa")
	}
	return p, nil
}

func optional(root, name string, limit int64) ([]byte, error) {
	path, err := regular(root, name)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("berkas sumber terlalu besar")
	}
	return b, err
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func write(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// A missing output requests a dry run. Publish only after SQLite, the private
// daemon journal and the sanitized configuration have all passed validation.
func Run(source, output string) (Report, error) {
	var result Report
	if source == "" {
		return result, errors.New("snapshot sumber wajib diberikan")
	}
	root, err := filepath.Abs(source)
	if err != nil {
		return result, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return result, err
	}
	if filepath.Dir(root) == root {
		return result, errors.New("gunakan salinan offline, bukan root sistem")
	}
	parent := os.TempDir()
	if output != "" {
		output, err = filepath.Abs(output)
		if err != nil {
			return result, err
		}
		parent, err = filepath.EvalSymlinks(filepath.Dir(output))
		if err != nil {
			return result, err
		}
		output = filepath.Join(parent, filepath.Base(output))
		if rel, e := filepath.Rel(root, output); e == nil && filepath.IsLocal(rel) {
			return result, errors.New("hasil harus di luar snapshot")
		}
		if _, e := os.Lstat(output); !os.IsNotExist(e) {
			return result, errors.New("tujuan sudah ada atau tidak dapat diperiksa")
		}
	}
	env, err := optional(root, oldEnv, 64<<10)
	if err != nil {
		return result, err
	}
	cfg, dbName, err := config(env)
	if err != nil {
		return result, err
	}
	src, err := regular(root, dbName)
	if err != nil {
		return result, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := regular(root, dbName+suffix); e != nil && !os.IsNotExist(e) {
			return result, e
		}
	}
	raw, err := optional(root, oldState, 32<<20)
	if err != nil {
		return result, err
	}
	settings, err := optional(root, oldSysctl, 64<<10)
	if err != nil {
		return result, err
	}
	work, err := os.MkdirTemp(parent, ".firewall404-import-")
	if err != nil {
		return result, err
	}
	defer func() {
		if work != "" {
			os.RemoveAll(work)
		}
	}()
	for _, sub := range []string{"web", "daemon", "config"} {
		if err = os.Mkdir(filepath.Join(work, sub), 0700); err != nil {
			return result, err
		}
	}
	if err = write(filepath.Join(work, "config", "firewall404.env"), cfg); err != nil {
		return result, err
	}
	if settings != nil {
		converted, e := forwarding(settings)
		if e != nil {
			return result, e
		}
		if err = write(filepath.Join(work, "config", "99-firewall404.conf"), converted); err != nil {
			return result, err
		}
	}
	dst := filepath.Join(work, "web", "firewall404.db")
	if err = write(dst, nil); err != nil {
		return result, err
	}
	counts, state, err := importDB(src, dst, raw)
	if err != nil {
		return result, fmt.Errorf("impor SQLite: %w", err)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return result, err
	}
	if err = write(filepath.Join(work, "daemon", "rules.json"), encoded); err != nil {
		return result, err
	}
	for _, sub := range []string{"web", "daemon", "config", ""} {
		if err = syncDir(filepath.Join(work, sub)); err != nil {
			return result, err
		}
	}
	final, err := optional(root, oldState, 32<<20)
	if err != nil {
		return result, err
	}
	if !bytes.Equal(raw, final) {
		return result, errors.New("jurnal berubah selama migrasi")
	}
	result = Report{counts: counts, Schema: storage.Version, Revision: state.Revision, Backend: state.Backend, Enabled: len(state.Rules)}
	if output == "" {
		return result, nil
	}
	if err = os.Rename(work, output); err != nil {
		return result, err
	}
	work = ""
	result.Published = true
	if err = syncDir(parent); err != nil {
		return result, fmt.Errorf("hasil tersedia tetapi fsync direktori gagal: %w", err)
	}
	return result, nil
}
