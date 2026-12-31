// The container runs this small supervisor as root. Only the manager's
// unprivileged UID runs commands. Workspace contents never select a path
// used by the supervisor for its output or reports.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const outputDir = "/run/office-step"
const uid = 1000

func main() {
	var err error
	if len(os.Args) > 1 {
		err = files(os.Args[1:])
	} else {
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "step report unavailable")
		os.Exit(1)
	}
}

func manifest(root string) (map[string]string, string, error) {
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		p, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".wrangler", ".cache", ".npm":
				return fs.SkipDir
			}
			return nil
		}
		if len(files) >= 100000 {
			return errors.New("workspace file limit exceeded")
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h := sha256.New()
		fmt.Fprintf(h, "%d\x00", info.Mode())
		switch {
		case info.Mode().IsRegular():
			f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				return err
			}
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			io.WriteString(h, target)
		default:
			return errors.New("unsupported workspace file")
		}
		// Hex encoding also distinguishes non-UTF8 filenames in the manifest.
		files[p] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	h := sha256.New()
	for _, path := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(h, "%x=%s\n", path, files[path])
	}
	return files, hex.EncodeToString(h.Sum(nil)), err
}

func changes(before, after map[string]string) []string {
	paths := []string{}
	for k, v := range after {
		if old, exists := before[k]; !exists {
			paths = append(paths, "A ./"+k)
		} else if old != v {
			paths = append(paths, "M ./"+k)
		}
	}
	for k := range before {
		if _, exists := after[k]; !exists {
			paths = append(paths, "D ./"+k)
		}
	}
	slices.Sort(paths)
	return paths
}

// Only the dedicated command UID can be swept. Process names and session
// groups can be changed by the child, so neither is an exemption.
func sweep() ([]int, error) {
	killed := []int{}
	for round := 0; round < 30; round++ {
		dirs, err := os.ReadDir("/proc")
		if err != nil {
			return nil, err
		}
		found := false
		for _, d := range dirs {
			pid, err := strconv.Atoi(d.Name())
			if err != nil || pid < 2 {
				continue
			}
			raw, err := os.ReadFile("/proc/" + d.Name() + "/status")
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			s := string(raw)
			if !strings.Contains(s, "\nUid:\t1000\t") || strings.Contains(s, "\nState:\tZ") {
				continue
			}
			found = true
			if err := syscall.Kill(pid, syscall.SIGKILL); err == nil {
				killed = append(killed, pid)
			} else if !errors.Is(err, syscall.ESRCH) {
				return nil, err
			}
		}
		if !found {
			return killed, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil, errors.New("manager processes remain")
}

// Use a pipe, never expose a seekable report file descriptor to the shell.
type stream struct {
	file *os.File
	n    int64
}

const outputLimit = 32 << 20

// Keep a bounded prefix and drain the pipe through command completion or
// timeout. Disconnecting on overflow could lose the entire step report.
func (s *stream) Write(p []byte) (int, error) {
	if remain := outputLimit - s.n; remain > 0 {
		n, err := s.file.Write(p[:min(remain, int64(len(p)))])
		if err != nil {
			return n, err
		}
	}
	s.n += int64(len(p))
	return len(p), nil
}
func (s *stream) dropped() int64 { return max(0, s.n-outputLimit) }

func run() error {
	ws, out := "/workspace", outputDir
	// This path exists only for the local Node test suite. It can never
	// disable the UID drop or process checks when running as root.
	actualUID := uid
	local := os.Geteuid() != 0 && os.Getenv("STEP_NO_SWEEP") == "1"
	if local {
		actualUID = os.Geteuid()
		ws = os.Getenv("STEP_WORKSPACE")
		if !filepath.IsAbs(ws) {
			return errors.New("local fixture path required")
		}
		var err error
		out, err = os.MkdirTemp("", "step-test-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(out)
	} else {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			return errors.New("container required")
		}
		if err := os.MkdirAll(outputDir, 0700); err != nil {
			return err
		}
		if err := os.Chmod(outputDir, 0700); err != nil {
			return err
		}
		if _, err := sweep(); err != nil {
			return err
		}
		if err := os.Chown(ws, uid, uid); err != nil {
			return err
		}
	}
	before, h1, err := manifest(ws)
	if err != nil {
		return err
	}
	expect := os.Getenv("STEP_EXPECT")
	continuity := expect == "" || h1 == expect
	seconds := 300
	if timeout := os.Getenv("STEP_TIMEOUT_S"); timeout != "" {
		seconds, err = strconv.Atoi(timeout)
		if err != nil || seconds < 1 || seconds > 900 {
			return errors.New("invalid timeout")
		}
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()
	args := []string{"/bin/bash", "-c", os.Getenv("STEP_COMMAND")}
	if upload := os.Getenv("STEP_UPLOAD"); upload != "" && !local {
		args = []string{"/usr/local/bin/step", "write", upload}
	}
	if !local {
		args = append([]string{"/usr/bin/setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs", "--bounding-set=-all", "--ambient-caps=-all", "--inh-caps=-all", "--"}, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = ws
	if os.Getenv("STEP_UPLOAD") != "" && !local {
		input, err := os.OpenFile(outputDir+"/upload", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer input.Close()
		if err := os.Remove(outputDir + "/upload"); err != nil {
			return err
		}
		cmd.Stdin = input
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/home/node", "LANG=C.UTF-8"}
	for _, k := range []string{"CURL_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "CLOUDFLARE_ACCOUNT_ID"} {
		if v, ok := os.LookupEnv(k); ok && !local {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	for _, name := range []string{"stdout", "stderr"} {
		f, err := os.OpenFile(filepath.Join(out, name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		if name == "stdout" {
			cmd.Stdout = &stream{file: f}
		} else {
			cmd.Stderr = &stream{file: f}
		}
	}
	code := 125
	if continuity {
		err = cmd.Run()
		if cmd.ProcessState == nil {
			return errors.New("command unavailable")
		}
		code = cmd.ProcessState.ExitCode()
	}
	killed := []int{}
	if !local {
		var stopErr error
		killed, stopErr = sweep()
		if stopErr != nil {
			return stopErr
		}
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return err
		}
	}
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	if timedOut {
		code = 124
	}
	after, h2, err := manifest(ws)
	if err != nil {
		return err
	}
	paths := changes(before, after)
	var expected any
	if expect != "" {
		expected = expect
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"step_key": os.Getenv("STEP_KEY"), "command_uid": actualUID, "interrupted": !continuity,
		"workspace":            map[string]any{"before": h1, "after": h2, "expected": expected, "continuity": continuity},
		"stdout_dropped_bytes": cmd.Stdout.(*stream).dropped(), "stderr_dropped_bytes": cmd.Stderr.(*stream).dropped(),
		"exit_code": code, "timed_out": timedOut, "duration_ms": time.Since(start).Milliseconds(),
		"changed": paths[:min(len(paths), 200)], "changed_count": len(paths), "killed": killed,
	})
}
