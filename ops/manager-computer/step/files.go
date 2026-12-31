package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Run every file tool under the same unprivileged UID. Unlike a prefix
// test, os.Root confines access across symlink and directory changes.
func files(args []string) error {
	invalid := errors.New("workspace file unavailable")
	if os.Geteuid() != uid || len(args) < 2 {
		return invalid
	}
	name, err := filepath.Rel("/workspace", args[1])
	if err != nil || !filepath.IsLocal(name) || name == ".record" || strings.HasPrefix(name, ".record/") {
		return invalid
	}
	root, err := os.OpenRoot("/workspace")
	if err != nil {
		return err
	}
	defer root.Close()
	out := map[string]any{"path": args[1]}
	switch args[0] {
	case "write":
		if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20+1))
		if err != nil || len(data) > 2<<20 {
			return invalid
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NONBLOCK, 0644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(data)
		return err
	case "list":
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		entries, err := f.ReadDir(500)
		if err != nil && err != io.EOF {
			return err
		}
		listed := []any{}
		for _, e := range entries {
			if e.Name() != ".record" {
				listed = append(listed, map[string]any{"name": e.Name(), "directory": e.IsDir()})
			}
		}
		out["entries"] = listed
	case "read":
		if len(args) != 3 {
			return invalid
		}
		limit, err := strconv.Atoi(args[2])
		if err != nil || limit < 1 || limit > 1<<20 {
			return invalid
		}
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		stat, err := f.Stat()
		if err != nil || !stat.Mode().IsRegular() || stat.Size() > 32<<20 {
			return invalid
		}
		h := sha256.New()
		first, err := io.ReadAll(io.LimitReader(io.TeeReader(f, h), int64(limit)))
		if err != nil {
			return err
		}
		if _, err = io.Copy(h, f); err != nil {
			return err
		}
		out["bytes"], out["sha256"], out["text"], out["truncated"] = stat.Size(), hex.EncodeToString(h.Sum(nil)), string(first), stat.Size() > int64(limit)
	default:
		return invalid
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
