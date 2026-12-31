package inspectcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var invalid = errors.New("missing, stale or inconsistent evidence")

func Main() {
	v, err := run(os.Args[1:], time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err = json.NewEncoder(os.Stdout).Encode(v); err != nil {
		os.Exit(1)
	}
}
func run(args []string, now time.Time) (any, error) {
	if len(args) >= 2 {
		switch args[0] {
		case "successor":
			if len(args) == 4 {
				return successor(args[1], args[2], args[3], now)
			}
		case "settlement":
			if len(args) == 4 {
				return settlement(args[1], args[2], args[3])
			}
		case "watch":
			if len(args) == 4 {
				return watch(args[1], args[2], args[3], now)
			}
		case "inventory":
			if len(args) == 2 {
				data, err := snapshot(args[1])
				if err != nil {
					return nil, err
				}
				return inspectFiles(data)
			}
		case "pack", "standby":
			if len(args) == 4 {
				return transport(args[0], args[1], args[2], args[3], now)
			}
		case "recover":
			if len(args) == 5 {
				return recoverRecord(args[1], args[2], args[3], args[4])
			}
		case "lists", "refresh":
			if len(args) == 2 {
				return lists(args[1], now, args[0] == "refresh", download)
			}
		}
	}
	return nil, errors.New("usage: office-check successor STANDBY ACTIVE PROOF | settlement DIR POLICY_SHA256 HEAD | watch REPO STATE POLICY_SHA256 | lists|refresh STATE | inventory DIR | pack|standby SOURCE OUTPUT APPROVAL | recover COMPANY HASH FILE OUTPUT")
}

// Publish a synced file in one step. All paths below a private state
// directory are constructed locally. Untrusted input never selects a path.
func publish(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err != nil {
		return err
	} else if e != nil {
		return e
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
