package verifycmd

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestPinnedModeRequiresRecord(t *testing.T) {
	if os.Getenv("OFFICE_VERIFY_FIXTURE") == "1" {
		os.Args = append([]string{"verify"}, os.Args[3:]...)
		Main()
		return
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"-signatures", "-operator-root", "bad"}, {"-leaks", "-operator-root", "bad"}, {"-signatures", "-certificates", dir}, {"-signatures", "-operator-root", ""}} {
		cmd := exec.Command(os.Args[0], append(append([]string{"-test.run=^TestPinnedModeRequiresRecord$", "--"}, args...), dir)...)
		cmd.Env = append(os.Environ(), "OFFICE_VERIFY_FIXTURE=1")
		b, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(b), "record directory") {
			t.Fatalf("%v: %v %s", args, err, b)
		}
	}
	if strings.Contains(scope(true), "complete") || !strings.Contains(scope(true), "omitted") {
		t.Fatal(scope(true))
	}
}
