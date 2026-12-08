package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const pidFile = "/tmp/ipk.pid"

func jout(v any) {
	b, _ := json.Marshal(v)
	os.Stdout.Write(append(b, '\n'))
}

func readPID() int {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		_ = os.Remove(pidFile)
		return 0
	}
	if err := syscall.Kill(pid, 0); err != nil {
		_ = os.Remove(pidFile)
		return 0
	}
	return pid
}

func iphBin() string {
	if p, err := exec.LookPath("iph"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "bin", "iph")
}

func runDaemon(interval int) {
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer func() {
		if b, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(os.Getpid()) {
			_ = os.Remove(pidFile)
		}
	}()
	bin := iphBin()
	fails := 0
	for {
		if err := exec.Command(bin, "key", "0xe1").Run(); err == nil {
			fails = 0
		} else {
			fails++
			if fails >= 3 {
				return
			}
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
}

func main() {
	args := os.Args[1:]
	cmd := "status"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "status":
		pid := readPID()
		if pid > 0 {
			jout(map[string]any{"running": true, "pid": pid})
		} else {
			jout(map[string]any{"running": false, "pid": nil})
		}
	case "stop":
		pid := readPID()
		if pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
		_ = os.Remove(pidFile)
		if pid > 0 {
			jout(map[string]any{"ok": true, "stopped_pid": pid})
		} else {
			jout(map[string]any{"ok": true, "stopped_pid": nil})
		}
	case "start":
		if pid := readPID(); pid > 0 {
			jout(map[string]any{"ok": true, "already_running": true, "pid": pid})
			return
		}
		interval := 25
		if len(args) > 1 {
			if n, err := strconv.Atoi(args[1]); err == nil && n >= 10 {
				interval = n
			}
		}
		exe, _ := os.Executable()
		c := exec.Command(exe, "_daemon", strconv.Itoa(interval))
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "ipk: start failed: %v\n", err)
			os.Exit(1)
		}
		time.Sleep(150 * time.Millisecond)
		jout(map[string]any{"ok": true, "pid": c.Process.Pid, "interval_sec": interval})
	case "_daemon":
		interval := 25
		if len(args) > 1 {
			if n, err := strconv.Atoi(args[1]); err == nil && n >= 10 {
				interval = n
			}
		}
		runDaemon(interval)
	default:
		fmt.Fprintln(os.Stderr, "usage: ipk start [interval_sec] | stop | status")
		os.Exit(64)
	}
}
