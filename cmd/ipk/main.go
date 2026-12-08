package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	otpSplitRe = regexp.MustCompile(`(?:^|[^\d])(\d{3})[-\s](\d{3})(?:[^\d]|$)`)
	otpRe      = regexp.MustCompile(`(?:^|[^\d])(\d{4,8})(?:[^\d]|$)`)
	dateRe     = regexp.MustCompile(`\b20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b`)
	timeRe     = regexp.MustCompile(`\b\d{1,2}:\d{2}(?::\d{2})?\b`)
	phoneRe    = regexp.MustCompile(`\+\d[\d\s\-()]{8,}`)
)

const (
	pidFile  = "/tmp/ipk.pid"
	lockFile = "/tmp/ipk.lock"
)

func jout(v any) {
	b, _ := json.Marshal(v)
	os.Stdout.Write(append(b, '\n'))
}

func fail(msg string, code int) {
	fmt.Fprintf(os.Stderr, "ipk: %s\n", msg)
	os.Exit(code)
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

func resolveBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "bin", name)
}

func runDaemon(interval int) {
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer func() {
		if b, err := os.ReadFile(pidFile); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(os.Getpid()) {
			_ = os.Remove(pidFile)
		}
	}()
	bin := resolveBin("iph")
	fails := 0
	for {
		lf, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600)
		if err == nil {
			if syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				// 1px corner swipe keeps screen awake without hiding on-screen keyboard or triggering status-bar scroll
				if err := exec.Command(bin, "swipe", "0,873,1,873").Run(); err == nil {
					fails = 0
				} else {
					fails++
					if fails >= 3 {
						_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
						_ = lf.Close()
						return
					}
				}
				_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			}
			_ = lf.Close()
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
}

func resolvePinFromProvider(provider, itemID, field string) (string, string) {
	var cmd *exec.Cmd
	switch provider {
	case "bwv":
		cmd = exec.Command(resolveBin("bwv"), "plugin")
	default:
		cmd = exec.Command(resolveBin(provider))
	}
	payload, _ := json.Marshal(map[string]any{
		"protocol": "agent-browser.plugin.v1",
		"type":     "pin.resolve",
		"request": map[string]any{
			"itemRef": itemID,
			"field":   field,
		},
	})
	cmd.Stdin = strings.NewReader(string(payload))
	out, err := cmd.Output()
	if err != nil {
		fail("provider '"+provider+"' failed", 1)
	}
	var resp struct {
		Success     bool   `json:"success"`
		Pin         string `json:"pin"`
		Name        string `json:"name"`
		UserMessage string `json:"userMessage"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		fail("invalid JSON from provider '"+provider+"'", 1)
	}
	if !resp.Success {
		msg := resp.UserMessage
		if msg == "" {
			msg = "provider returned success=false"
		}
		fail(msg, 2)
	}
	if resp.Pin == "" {
		fail("provider returned empty PIN", 2)
	}
	for _, r := range resp.Pin {
		if r < '0' || r > '9' {
			fail("PIN must contain only digits 0-9", 2)
		}
	}
	return resp.Pin, resp.Name
}

type iphElement struct {
	Role     string `json:"role"`
	Label    string `json:"label"`
	Enabled  bool   `json:"enabled"`
	OnScreen bool   `json:"on_screen"`
	Frame    struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
		W float64 `json:"w"`
		H float64 `json:"h"`
	} `json:"frame"`
}

type iphScreen struct {
	Elements []iphElement `json:"elements"`
}

func readScreen(iphBin string) (iphScreen, error) {
	out, err := exec.Command(iphBin, "read").Output()
	if err != nil {
		return iphScreen{}, err
	}
	var sc iphScreen
	if err := json.Unmarshal(out, &sc); err != nil {
		return iphScreen{}, err
	}
	return sc, nil
}

func extractPinPad(sc iphScreen) (map[string]string, bool) {
	coords := map[string]string{}
	delDisabled := false
	for _, el := range sc.Elements {
		if !el.OnScreen {
			continue
		}
		lbl := strings.TrimSpace(el.Label)
		low := strings.ToLower(lbl)
		if (low == "backspace" || low == "стереть" || low == "delete") && !el.Enabled {
			delDisabled = true
		}
		if len(lbl) == 1 && lbl[0] >= '0' && lbl[0] <= '9' && el.Frame.W > 0 && el.Frame.H > 0 {
			cx := int(el.Frame.X + el.Frame.W/2)
			cy := int(el.Frame.Y + el.Frame.H/2)
			coords[lbl] = fmt.Sprintf("%d,%d", cx, cy)
		}
	}
	return coords, delDisabled
}

func cmdPin(provider, itemID, field string) {
	if itemID == "" {
		fail("usage: ipk pin [--provider bwv] --id <uuid> [--field pin]", 64)
	}
	pin, name := resolvePinFromProvider(provider, itemID, field)
	iphBin := resolveBin("iph")

	// Serialize against keep-alive daemon in one place
	if lf, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX)
		defer func() {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
		}()
	}

	sc, err := readScreen(iphBin)
	if err != nil {
		fail("iph read failed: "+err.Error(), 1)
	}
	coords, delWasDisabled := extractPinPad(sc)
	for _, r := range pin {
		if _, ok := coords[string(r)]; !ok {
			fail("PIN keypad not visible on current screen (missing digit "+string(r)+")", 2)
		}
	}

	tapFast := func(d string) {
		c := exec.Command(iphBin, "tap", "--no-wait", coords[d])
		if out, err := c.CombinedOutput(); err != nil {
			fail("iph tap failed: "+strings.TrimSpace(string(out)), 1)
		}
	}

	// Tap first digit; if delete button was disabled and stayed disabled, retry first digit once
	tapFast(pin[:1])
	if delWasDisabled {
		if sc2, err := readScreen(iphBin); err == nil {
			if _, stillDis := extractPinPad(sc2); stillDis {
				tapFast(pin[:1])
			}
		}
	}
	for i := 1; i < len(pin); i++ {
		time.Sleep(80 * time.Millisecond)
		tapFast(pin[i : i+1])
	}

	time.Sleep(800 * time.Millisecond)
	if scEnd, err := readScreen(iphBin); err == nil {
		endCoords, _ := extractPinPad(scEnd)
		if len(endCoords) >= 10 {
			jout(map[string]any{"ok": false, "reason": "still_on_pin_screen", "id": itemID, "name": name, "digits": len(pin)})
			os.Exit(2)
		}
	}
	jout(map[string]any{"ok": true, "id": itemID, "name": name, "digits": len(pin)})
}

func extractOTP(text string) string {
	clean := phoneRe.ReplaceAllString(text, " ")
	clean = dateRe.ReplaceAllString(clean, " ")
	clean = timeRe.ReplaceAllString(clean, " ")
	if m := otpSplitRe.FindStringSubmatch(clean); len(m) == 3 {
		return m[1] + m[2]
	}
	if m := otpRe.FindStringSubmatch(clean); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func extractScreenOTPs(sc iphScreen, match string) []map[string]any {
	want := strings.ToLower(strings.TrimSpace(match))
	seen := map[string]bool{}
	out := []map[string]any{}
	for _, el := range sc.Elements {
		lbl := strings.TrimSpace(el.Label)
		if lbl == "" {
			continue
		}
		if want != "" && !strings.Contains(strings.ToLower(lbl), want) {
			continue
		}
		code := extractOTP(lbl)
		if code == "" || seen[code] {
			continue
		}
		seen[code] = true
		preview := strings.ReplaceAll(lbl, "\n", " ")
		if len(preview) > 140 {
			preview = preview[:140]
		}
		out = append(out, map[string]any{
			"code":         code,
			"text_preview": preview,
		})
	}
	return out
}

func cmdOTP(match string, openSMS, raw bool) {
	iphBin := resolveBin("iph")
	if lf, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX)
		defer func() {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
		}()
	}
	if readPID() == 0 {
		defer func() { _ = exec.Command(iphBin, "stop").Run() }()
	}
	if openSMS {
		if out, err := exec.Command(iphBin, "launch", "com.apple.MobileSMS").CombinedOutput(); err != nil {
			fail("iph launch MobileSMS failed: "+strings.TrimSpace(string(out)), 1)
		}
		time.Sleep(600 * time.Millisecond)
	}
	sc, err := readScreen(iphBin)
	if err != nil {
		fail("iph read failed: "+err.Error(), 1)
	}
	results := extractScreenOTPs(sc, match)
	if raw {
		if len(results) == 0 {
			fail("no OTP found on iPhone screen", 1)
		}
		fmt.Println(results[0]["code"])
		return
	}
	jout(results)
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
			fail("start failed: "+err.Error(), 1)
		}
		time.Sleep(150 * time.Millisecond)
		jout(map[string]any{"ok": true, "pid": c.Process.Pid, "interval_sec": interval})
	case "pin":
		provider, id, field := "bwv", "", ""
		rest := args[1:]
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--provider":
				if i+1 < len(rest) {
					provider = rest[i+1]
					i++
				}
			case "--id":
				if i+1 < len(rest) {
					id = rest[i+1]
					i++
				}
			case "--field":
				if i+1 < len(rest) {
					field = rest[i+1]
					i++
				}
			default:
				if id == "" {
					id = rest[i]
				}
			}
		}
		cmdPin(provider, id, field)
	case "otp":
		match := ""
		openSMS, raw := false, false
		rest := args[1:]
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "-r", "--raw":
				raw = true
			case "--sms":
				openSMS = true
			case "--match":
				if i+1 < len(rest) {
					match = rest[i+1]
					i++
				}
			default:
				if match == "" {
					match = rest[i]
				}
			}
		}
		cmdOTP(match, openSMS, raw)
	case "_daemon":
		interval := 25
		if len(args) > 1 {
			if n, err := strconv.Atoi(args[1]); err == nil && n >= 10 {
				interval = n
			}
		}
		runDaemon(interval)
	default:
		fmt.Fprintln(os.Stderr, "usage: ipk start [interval_sec] | stop | status | pin [--provider bwv] --id <uuid> [--field pin] | otp [--sms] [--match <str>] [-r]")
		os.Exit(64)
	}
}
