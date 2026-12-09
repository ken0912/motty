// This tiny caller links against Motty v0.4.64. The running parent's PID is
// this process; the copy, job arguments, CreateProcess flags and readiness
// pipe are all the ones shipped in that release. The helper itself is the
// installed release binary and runs the actual install/restart job.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"motty/internal/selfupdate"
)

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	exe, updates, staged := os.Args[1], os.Args[2], os.Args[3]
	install, reason := selfupdate.Detect(exe, selfupdate.SystemEnv())
	if reason != selfupdate.ReasonNone || install.Kind != selfupdate.KindWindowsSetup {
		fmt.Printf("unexpected installation: reason=%d kind=%v\n", reason, install.Kind)
		os.Exit(1)
	}

	u := selfupdate.Updater{Dir: updates}
	err := u.Launch(selfupdate.Staged{Install: install, Path: staged, Version: "0.4.69"}, nil)
	if err != nil {
		fmt.Println(err)
		var pe *os.PathError
		var errno syscall.Errno
		if errors.As(err, &pe) && errors.As(pe.Err, &errno) {
			fmt.Printf("operation=%s win32=%d\n", pe.Op, errno)
			helper := filepath.Join(updates, "helper", "motty-update.exe")
			if pe.Op == "fork/exec" && strings.EqualFold(pe.Path, helper) && errno == 740 {
				os.Exit(74)
			}
		}
		os.Exit(1)
	}
	fmt.Println("ready received by v0.4.64 Updater.Launch")
	// Keep the real parent alive just long enough for the observer to open
	// the waiting helper's process handle and record its final exit code.
	var release string
	if _, err := fmt.Scanln(&release); err != nil || release != "exit" {
		os.Exit(1)
	}
}
