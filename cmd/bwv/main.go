package main

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"hash"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	keychainService     = "bwv-session"
	keychainMaskService = "bwv-mask-secrets"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	otpSplitRe = regexp.MustCompile(`(?:^|[^\d])(\d{3})[-\s](\d{3})(?:[^\d]|$)`)
	otpRe      = regexp.MustCompile(`(?:^|[^\d])(\d{4,8})(?:[^\d]|$)`)
	verRe      = regexp.MustCompile(`\b\d+\.\d+(?:\.\d+)+\b`)
	dateRe     = regexp.MustCompile(`\b20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b`)
	timeRe     = regexp.MustCompile(`\b\d{1,2}:\d{2}(?::\d{2})?\b`)
	phoneRe    = regexp.MustCompile(`\+\d[\d\s\-()]{8,}`)
	nonDig     = regexp.MustCompile(`\D`)

	ssoBlocklist = map[string]bool{
		"accounts.google.com":       true,
		"login.microsoftonline.com": true,
		"login.live.com":            true,
		"appleid.apple.com":         true,
		"idmsa.apple.com":           true,
		"auth0.com":                 true,
		"okta.com":                  true,
	}
)

func jout(v any) {
	b, _ := json.Marshal(v)
	os.Stdout.Write(append(b, '\n'))
}

func fail(msg string, code int) {
	fmt.Fprintf(os.Stderr, "bwv: %s\n", msg)
	os.Exit(code)
}

func kcAccount() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "default"
}

func kcGet() string {
	if s := strings.TrimSpace(os.Getenv("BW_SESSION")); s != "" {
		return s
	}
	out, err := exec.Command("security", "find-generic-password", "-a", kcAccount(), "-s", keychainService, "-w").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func kcSet(session string) error {
	return exec.Command("security", "add-generic-password", "-U", "-a", kcAccount(), "-s", keychainService, "-w", session).Run()
}

func kcDel() {
	_ = exec.Command("security", "delete-generic-password", "-a", kcAccount(), "-s", keychainService).Run()
	_ = exec.Command("security", "delete-generic-password", "-a", kcAccount(), "-s", keychainMaskService).Run()
}

func kcGetMask() []string {
	out, err := exec.Command("security", "find-generic-password", "-a", kcAccount(), "-s", keychainMaskService, "-w").Output()
	if err != nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer gr.Close()
	plain, err := io.ReadAll(gr)
	if err != nil {
		return nil
	}
	var secrets []string
	for _, line := range strings.Split(string(plain), "\n") {
		if len(line) >= 6 {
			secrets = append(secrets, line)
		}
	}
	return secrets
}

func refreshMaskCache() int {
	raw, err := bwRun([]string{"list", "items"}, true, "")
	if err != nil {
		return 0
	}
	var items []bwItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return 0
	}
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) >= 6 && !strings.ContainsAny(s, "\r\n") && !seen[s] {
			seen[s] = true
		}
	}
	for _, it := range items {
		if it.Login != nil {
			add(it.Login.Password)
		}
		if it.Card != nil {
			add(it.Card.Number)
		}
	}
	secrets := make([]string, 0, len(seen))
	for s := range seen {
		secrets = append(secrets, s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte(strings.Join(secrets, "\n")))
	_ = gw.Close()
	enc := base64.StdEncoding.EncodeToString(buf.Bytes())
	_ = exec.Command("security", "add-generic-password", "-U", "-a", kcAccount(), "-s", keychainMaskService, "-w", enc).Run()
	return len(secrets)
}

func maskVaultSecrets(in string, secrets []string) string {
	if len(secrets) == 0 || in == "" {
		return in
	}
	pairs := make([]string, 0, len(secrets)*4)
	for _, s := range secrets {
		if len(s) < 6 {
			continue
		}
		pairs = append(pairs, s, "[REDACTED:VAULT]")
		if esc := url.QueryEscape(s); esc != s {
			pairs = append(pairs, esc, "[REDACTED:VAULT]")
		}
	}
	return strings.NewReplacer(pairs...).Replace(in)
}

func cmdMask(refresh bool) {
	if refresh {
		n := refreshMaskCache()
		jout(map[string]any{"ok": true, "cached_secrets": n})
		return
	}
	data, _ := io.ReadAll(os.Stdin)
	if len(data) == 0 {
		return
	}
	secrets := kcGetMask()
	if len(secrets) == 0 {
		_, _ = os.Stdout.Write(data)
		return
	}
	_, _ = os.Stdout.WriteString(maskVaultSecrets(string(data), secrets))
}

func bwRun(args []string, needSession bool, stdin string) ([]byte, error) {
	cmd := exec.Command("bw", append([]string{"--nointeraction"}, args...)...)
	cmd.Env = os.Environ()
	if needSession {
		sess := kcGet()
		if sess == "" {
			return nil, fmt.Errorf("vault is locked (no session in Keychain). Run 'bwv unlock' in terminal")
		}
		cmd.Env = append(cmd.Env, "BW_SESSION="+sess)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return out, nil
}

func bwMust(args []string, needSession bool, stdin string) []byte {
	out, err := bwRun(args, needSession, stdin)
	if err != nil {
		fail(err.Error(), 2)
	}
	return out
}

func extractHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func baseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return host
}

type bwItem struct {
	ID           string  `json:"id"`
	Type         int     `json:"type"`
	Name         string  `json:"name"`
	FolderID     *string `json:"folderId"`
	RevisionDate string  `json:"revisionDate"`
	Fields       []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"fields"`
	Login *struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		URIs     []struct {
			Match *int   `json:"match,omitempty"`
			URI   string `json:"uri"`
		} `json:"uris"`
	} `json:"login"`
	Card *struct {
		CardholderName string `json:"cardholderName"`
		Brand          string `json:"brand"`
		Number         string `json:"number"`
		ExpMonth       string `json:"expMonth"`
		ExpYear        string `json:"expYear"`
	} `json:"card"`
}

func isCardExpired(mStr, yStr string) bool {
	m, err1 := strconv.Atoi(strings.TrimSpace(mStr))
	y, err2 := strconv.Atoi(strings.TrimSpace(yStr))
	if err1 != nil || err2 != nil {
		return false
	}
	if y < 100 {
		y += 2000
	}
	now := time.Now()
	return y < now.Year() || (y == now.Year() && m < int(now.Month()))
}

func itemMeta(it bwItem) map[string]any {
	tname := map[int]string{1: "login", 2: "note", 3: "card", 4: "identity"}[it.Type]
	if tname == "" {
		tname = strconv.Itoa(it.Type)
	}
	m := map[string]any{
		"id":            it.ID,
		"type":          tname,
		"name":          it.Name,
		"folder_id":     it.FolderID,
		"revision_date": it.RevisionDate,
	}
	if it.Type == 1 && it.Login != nil {
		uris := make([]string, 0, len(it.Login.URIs))
		for _, u := range it.Login.URIs {
			if u.URI != "" {
				uris = append(uris, u.URI)
			}
		}
		m["username"] = it.Login.Username
		m["uris"] = uris
		m["has_totp"] = it.Login.TOTP != ""
	}
	if it.Type == 3 && it.Card != nil {
		digits := nonDig.ReplaceAllString(it.Card.Number, "")
		last4 := ""
		if len(digits) >= 4 {
			last4 = digits[len(digits)-4:]
		}
		m["cardholder"] = it.Card.CardholderName
		m["brand"] = it.Card.Brand
		m["last4"] = last4
		m["exp_month"] = it.Card.ExpMonth
		m["exp_year"] = it.Card.ExpYear
		m["expired"] = isCardExpired(it.Card.ExpMonth, it.Card.ExpYear)
	}
	return m
}

func computeTOTP(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, fmt.Errorf("item has no TOTP secret")
	}
	secret := s
	digits := 6
	period := 30
	algo := "sha1"
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0, err
		}
		q := u.Query()
		secret = q.Get("secret")
		if v := q.Get("digits"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				digits = n
			}
		}
		if v := q.Get("period"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				period = n
			}
		}
		if v := q.Get("algorithm"); v != "" {
			algo = strings.ToLower(v)
		}
	}
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(secret))
	if rem := len(clean) % 8; rem != 0 {
		clean += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(clean)
	if err != nil {
		return "", 0, fmt.Errorf("invalid TOTP secret: %w", err)
	}
	now := time.Now().Unix()
	counter := uint64(now / int64(period))
	ttl := period - int(now%int64(period))

	var hFn func() hash.Hash
	switch algo {
	case "sha256":
		hFn = sha256.New
	case "sha512":
		hFn = sha512.New
	default:
		hFn = sha1.New
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(hFn, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	codeInt := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, codeInt%mod), ttl, nil
}

func chatDBPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Messages", "chat.db")
}

func notifDBPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Group Containers", "group.com.apple.usernoted", "db2", "db")
}

func notifDBReadable() bool {
	p := notifDBPath()
	if _, err := os.Stat(p); err != nil {
		return false
	}
	return exec.Command("/usr/bin/sqlite3", "-readonly", p, "SELECT 1 FROM record LIMIT 1;").Run() == nil
}

func smsDBInfo() (bool, int) {
	p := chatDBPath()
	if _, err := os.Stat(p); err != nil {
		return false, 0
	}
	out, err := exec.Command("/usr/bin/sqlite3", "-readonly", p, "SELECT count(*) FROM message;").Output()
	if err != nil {
		return false, 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return true, n
}

func extractOTP(text string) string {
	clean := phoneRe.ReplaceAllString(text, " ")
	clean = dateRe.ReplaceAllString(clean, " ")
	clean = timeRe.ReplaceAllString(clean, " ")
	clean = verRe.ReplaceAllString(clean, " ")
	if m := otpSplitRe.FindStringSubmatch(clean); len(m) == 3 {
		return m[1] + m[2]
	}
	if m := otpRe.FindStringSubmatch(clean); len(m) >= 2 {
		return m[1]
	}
	return ""
}

func decodeAttributedBody(hexStr string) string {
	if hexStr == "" {
		return ""
	}
	data, err := hex.DecodeString(hexStr)
	if err != nil {
		return ""
	}
	idx := bytes.Index(data, []byte("NSString"))
	if idx < 0 {
		return ""
	}
	rest := data[idx+len("NSString"):]
	plus := bytes.IndexByte(rest, '+')
	if plus < 0 || plus > 16 || plus+1 >= len(rest) {
		return ""
	}
	pos := plus + 1
	b := rest[pos]
	var length, start int
	switch b {
	case 0x81:
		if pos+3 > len(rest) {
			return ""
		}
		length = int(binary.LittleEndian.Uint16(rest[pos+1 : pos+3]))
		start = pos + 3
	case 0x82:
		if pos+5 > len(rest) {
			return ""
		}
		length = int(binary.LittleEndian.Uint32(rest[pos+1 : pos+5]))
		start = pos + 5
	default:
		length = int(b)
		start = pos + 1
	}
	if length <= 0 || start+length > len(rest) {
		return ""
	}
	return string(rest[start : start+length])
}

func cmdStatus() {
	sess := kcGet()
	cmd := exec.Command("bw", "status")
	cmd.Env = os.Environ()
	if sess != "" {
		cmd.Env = append(cmd.Env, "BW_SESSION="+sess)
	}
	var info map[string]any
	if out, err := cmd.Output(); err == nil {
		_ = json.Unmarshal(out, &info)
	}
	smsOK, smsRows := smsDBInfo()
	jout(map[string]any{
		"bw_status":           info["status"],
		"user":                info["userEmail"],
		"last_sync":           info["lastSync"],
		"session_in_keychain": sess != "",
		"sms_db_readable":     smsOK,
		"sms_db_rows":         smsRows,
		"notif_db_readable":   notifDBReadable(),
	})
}

func cmdUnlock() {
	cmd := exec.Command("bw", "unlock", "--raw")
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) == "" {
		fail("unlock failed", 1)
	}
	if err := kcSet(strings.TrimSpace(string(out))); err != nil {
		fail("keychain save failed: "+err.Error(), 1)
	}
	n := refreshMaskCache()
	jout(map[string]any{"ok": true, "status": "unlocked", "cached_secrets": n})
}

func cmdLock() {
	_ = exec.Command("bw", "lock").Run()
	kcDel()
	jout(map[string]any{"ok": true, "status": "locked"})
}

func cmdMatch(rawURL string) {
	host := extractHost(rawURL)
	if host == "" {
		fail("invalid url/host: "+rawURL, 64)
	}
	bd := baseDomain(host)
	var items []bwItem
	if err := json.Unmarshal(bwMust([]string{"list", "items"}, true, ""), &items); err != nil {
		fail(err.Error(), 1)
	}
	exact := []map[string]any{}
	domain := []map[string]any{}
	for _, it := range items {
		if it.Type != 1 || it.Login == nil {
			continue
		}
		matchedExact, matchedDom := false, false
		for _, u := range it.Login.URIs {
			h := extractHost(u.URI)
			if h == "" {
				continue
			}
			if h == host {
				matchedExact = true
			} else if baseDomain(h) == bd {
				matchedDom = true
			}
		}
		if matchedExact {
			exact = append(exact, itemMeta(it))
		} else if matchedDom {
			domain = append(domain, itemMeta(it))
		}
	}
	jout(append(exact, domain...))
}

func cmdSearch(query string) {
	var items []bwItem
	if err := json.Unmarshal(bwMust([]string{"list", "items", "--search", query}, true, ""), &items); err != nil {
		fail(err.Error(), 1)
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		out = append(out, itemMeta(it))
	}
	jout(out)
}

func cmdCards(includeAll bool) {
	var items []bwItem
	if err := json.Unmarshal(bwMust([]string{"list", "items"}, true, ""), &items); err != nil {
		fail(err.Error(), 1)
	}
	out := []map[string]any{}
	for _, it := range items {
		if it.Type != 3 {
			continue
		}
		m := itemMeta(it)
		if includeAll || !m["expired"].(bool) {
			out = append(out, m)
		}
	}
	jout(out)
}

func cmdTOTP(itemID string, raw bool) {
	if !uuidRe.MatchString(itemID) {
		fail("totp requires exact item UUID (--id <uuid>). Use 'bwv match' or 'bwv search' first.", 64)
	}
	var it bwItem
	if err := json.Unmarshal(bwMust([]string{"get", "item", itemID}, true, ""), &it); err != nil {
		fail(err.Error(), 1)
	}
	if it.Login == nil {
		fail("item is not a login", 3)
	}
	code, ttl, err := computeTOTP(it.Login.TOTP)
	if err != nil {
		fail(err.Error(), 3)
	}
	if raw {
		fmt.Println(code)
		return
	}
	jout(map[string]any{"id": itemID, "name": it.Name, "code": code, "ttl": ttl})
}

type otpEntry struct {
	Source      string `json:"source"`
	Sender      string `json:"sender"`
	Code        string `json:"code"`
	AgeS        int64  `json:"age_s"`
	TextPreview string `json:"text_preview"`
}

func parseNotifPlistXML(xmlBytes []byte) (title, subt, body string) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var curKey string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "key":
			var k string
			if dec.DecodeElement(&k, &se) == nil {
				curKey = k
			}
		case "string":
			var v string
			if dec.DecodeElement(&v, &se) == nil {
				switch curKey {
				case "titl":
					if title == "" {
						title = v
					}
				case "subt":
					if subt == "" {
						subt = v
					}
				case "body":
					if body == "" {
						body = v
					}
				}
			}
			curKey = ""
		default:
			if se.Name.Local != "dict" && se.Name.Local != "plist" {
				curKey = ""
			}
		}
	}
	return title, subt, body
}

func readSMSOTPs(seconds int) ([]otpEntry, error) {
	p := chatDBPath()
	appleNow := time.Now().Unix() - 978307200
	cutoffNS := (appleNow - int64(seconds)) * 1_000_000_000
	q := fmt.Sprintf(
		"SELECT COALESCE(h.id,'') AS sender, COALESCE(m.text,'') AS text, COALESCE(HEX(m.attributedBody),'') AS abody, m.date AS mdate "+
			"FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID "+
			"WHERE m.is_from_me = 0 AND (m.text IS NOT NULL OR m.attributedBody IS NOT NULL) AND m.date >= %d "+
			"ORDER BY m.date DESC LIMIT 30;",
		cutoffNS,
	)
	out, err := exec.Command("/usr/bin/sqlite3", "-readonly", "-json", p, q).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("cannot read Messages DB (grant Full Disk Access to terminal): %s", strings.TrimSpace(string(out)))
	}
	var rows []struct {
		Sender string `json:"sender"`
		Text   string `json:"text"`
		ABody  string `json:"abody"`
		MDate  int64  `json:"mdate"`
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		_ = json.Unmarshal(out, &rows)
	}
	results := []otpEntry{}
	for _, r := range rows {
		txt := r.Text
		if txt == "" {
			txt = decodeAttributedBody(r.ABody)
		}
		code := extractOTP(txt)
		if code == "" {
			continue
		}
		age := appleNow - (r.MDate / 1_000_000_000)
		if age < 0 {
			age = 0
		}
		preview := strings.ReplaceAll(txt, "\n", " ")
		if len(preview) > 120 {
			preview = preview[:120]
		}
		results = append(results, otpEntry{
			Source:      "sms",
			Sender:      r.Sender,
			Code:        code,
			AgeS:        age,
			TextPreview: preview,
		})
	}
	return results, nil
}

func readNotifOTPs(seconds int) []otpEntry {
	p := notifDBPath()
	appleNow := time.Now().Unix() - 978307200
	cutoff := appleNow - int64(seconds)
	q := fmt.Sprintf(
		"SELECT COALESCE(a.identifier,'') AS app, r.delivered_date AS ddate, COALESCE(HEX(r.data),'') AS hdata "+
			"FROM record r JOIN app a ON r.app_id = a.app_id "+
			"WHERE r.delivered_date >= %d ORDER BY r.delivered_date DESC LIMIT 30;",
		cutoff,
	)
	out, err := exec.Command("/usr/bin/sqlite3", "-readonly", "-json", p, q).Output()
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return nil
	}
	var rows []struct {
		App   string  `json:"app"`
		DDate float64 `json:"ddate"`
		HData string  `json:"hdata"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil
	}
	results := []otpEntry{}
	for _, r := range rows {
		rawBytes, err := hex.DecodeString(r.HData)
		if err != nil || len(rawBytes) == 0 {
			continue
		}
		pl := exec.Command("/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-")
		pl.Stdin = bytes.NewReader(rawBytes)
		xmlOut, err := pl.Output()
		if err != nil {
			continue
		}
		title, subt, body := parseNotifPlistXML(xmlOut)
		parts := []string{}
		for _, s := range []string{title, subt, body} {
			if t := strings.TrimSpace(s); t != "" {
				parts = append(parts, t)
			}
		}
		full := strings.Join(parts, " — ")
		code := extractOTP(full)
		if code == "" {
			continue
		}
		age := appleNow - int64(r.DDate)
		if age < 0 {
			age = 0
		}
		preview := strings.ReplaceAll(full, "\n", " ")
		if len(preview) > 120 {
			preview = preview[:120]
		}
		sender := title
		if sender == "" {
			sender = r.App
		}
		results = append(results, otpEntry{
			Source:      "push",
			Sender:      sender,
			Code:        code,
			AgeS:        age,
			TextPreview: preview,
		})
	}
	return results
}

func cmdSMS(seconds int, raw bool) {
	results, err := readSMSOTPs(seconds)
	if err != nil {
		fail(err.Error(), 2)
	}
	if raw {
		if len(results) == 0 {
			fail(fmt.Sprintf("no OTP SMS in last %ds", seconds), 1)
		}
		fmt.Println(results[0].Code)
		return
	}
	jout(results)
}

func cmdOTP(seconds int, raw bool) {
	smsRows, _ := readSMSOTPs(seconds)
	notifRows := readNotifOTPs(seconds)
	all := append(smsRows, notifRows...)
	sort.Slice(all, func(i, j int) bool {
		return all[i].AgeS < all[j].AgeS
	})
	seen := map[string]bool{}
	dedup := make([]otpEntry, 0, len(all))
	for _, e := range all {
		if seen[e.Code] {
			continue
		}
		seen[e.Code] = true
		dedup = append(dedup, e)
	}
	if raw {
		if len(dedup) == 0 {
			fail(fmt.Sprintf("no OTP in last %ds", seconds), 1)
		}
		fmt.Println(dedup[0].Code)
		return
	}
	jout(dedup)
}

func cmdAddURI(itemID, rawURL string, force bool) {
	if !uuidRe.MatchString(itemID) {
		fail("add-uri requires exact item UUID (--id <uuid>)", 64)
	}
	host := extractHost(rawURL)
	if host == "" {
		fail("invalid url: "+rawURL, 64)
	}
	if !force && (ssoBlocklist[host] || ssoBlocklist[baseDomain(host)]) {
		fail(fmt.Sprintf("refusing to bind shared SSO domain '%s' (pass --force to override)", host), 2)
	}
	raw := bwMust([]string{"get", "item", itemID}, true, "")
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		fail(err.Error(), 1)
	}
	if t, _ := obj["type"].(float64); int(t) != 1 {
		fail("item is not a login item", 2)
	}
	home, _ := os.UserHomeDir()
	bdir := filepath.Join(home, ".local", "share", "bwv", "backups")
	_ = os.MkdirAll(bdir, 0o700)
	bpath := filepath.Join(bdir, fmt.Sprintf("%s-%d.json", itemID, time.Now().Unix()))
	if err := os.WriteFile(bpath, raw, 0o600); err != nil {
		fail("backup failed: "+err.Error(), 1)
	}
	login, _ := obj["login"].(map[string]any)
	if login == nil {
		login = map[string]any{}
		obj["login"] = login
	}
	uris, _ := login["uris"].([]any)
	for _, entry := range uris {
		if em, ok := entry.(map[string]any); ok {
			if u, _ := em["uri"].(string); extractHost(u) == host {
				jout(map[string]any{"ok": true, "changed": false, "id": itemID, "host": host})
				return
			}
		}
	}
	uris = append(uris, map[string]any{"match": 1, "uri": rawURL})
	login["uris"] = uris
	merged, _ := json.Marshal(obj)
	enc := strings.TrimSpace(string(bwMust([]string{"encode"}, false, string(merged))))
	bwMust([]string{"edit", "item", itemID, enc}, true, "")
	bwMust([]string{"sync"}, true, "")
	jout(map[string]any{"ok": true, "changed": true, "id": itemID, "added_uri": rawURL, "backup": bpath})
}

func pluginReply(obj map[string]any) {
	obj["protocol"] = "agent-browser.plugin.v1"
	jout(obj)
	os.Exit(0)
}

func cmdPlugin() {
	raw, _ := io.ReadAll(os.Stdin)
	var req struct {
		Type    string `json:"type"`
		Request struct {
			ProfileName string `json:"profileName"`
			ItemRef     string `json:"itemRef"`
			URL         string `json:"url"`
			Field       string `json:"field"`
		} `json:"request"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		pluginReply(map[string]any{"success": false, "userMessage": "Invalid plugin JSON request."})
	}
	if req.Type == "plugin.manifest" {
		pluginReply(map[string]any{
			"success": true,
			"manifest": map[string]any{
				"name":         "bwv",
				"capabilities": []string{"credential.read"},
				"description":  "Bitwarden credential provider via bwv (UUID-first)",
			},
		})
	}
	if req.Type == "pin.resolve" {
		if kcGet() == "" {
			pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden vault is locked. Run 'bwv unlock' in terminal, then retry."})
		}
		ref := strings.TrimSpace(req.Request.ItemRef)
		if !uuidRe.MatchString(ref) {
			pluginReply(map[string]any{"success": false, "userMessage": "pin.resolve requires exact item UUID."})
		}
		out, err := bwRun([]string{"get", "item", ref}, true, "")
		if err != nil {
			pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden item not found or session expired. Run 'bwv unlock'."})
		}
		var it bwItem
		_ = json.Unmarshal(out, &it)
		pin := ""
		target := strings.ToLower(strings.TrimSpace(req.Request.Field))
		if target != "" {
			for _, f := range it.Fields {
				if strings.ToLower(strings.TrimSpace(f.Name)) == target {
					pin = strings.TrimSpace(f.Value)
					break
				}
			}
		} else {
			for _, f := range it.Fields {
				if strings.ToLower(strings.TrimSpace(f.Name)) == "pin" {
					pin = strings.TrimSpace(f.Value)
					break
				}
			}
			if pin == "" && it.Login != nil {
				pin = strings.TrimSpace(it.Login.Password)
			}
		}
		if pin == "" {
			pluginReply(map[string]any{"success": false, "userMessage": "No PIN found in item (add custom field 'pin' or numeric password)."})
		}
		for _, r := range pin {
			if r < '0' || r > '9' {
				pluginReply(map[string]any{"success": false, "userMessage": "PIN must contain only digits 0-9."})
			}
		}
		pluginReply(map[string]any{"success": true, "pin": pin, "name": it.Name})
	}
	if req.Type != "credential.resolve" {
		pluginReply(map[string]any{"success": false, "userMessage": "Unsupported request type: " + req.Type})
	}
	if kcGet() == "" {
		pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden vault is locked. Run 'bwv unlock' in terminal, then retry."})
	}
	ref := strings.TrimSpace(req.Request.ItemRef)
	if ref == "" {
		ref = strings.TrimSpace(req.Request.ProfileName)
	}
	if ref == "" {
		pluginReply(map[string]any{"success": false, "userMessage": "Pass --item <bw-uuid> from 'bwv match' or 'bwv search'."})
	}
	var it bwItem
	if uuidRe.MatchString(ref) {
		out, err := bwRun([]string{"get", "item", ref}, true, "")
		if err != nil {
			pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden item not found or session expired. Run 'bwv unlock'."})
		}
		_ = json.Unmarshal(out, &it)
	} else {
		out, err := bwRun([]string{"list", "items", "--search", ref}, true, "")
		if err != nil {
			pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden search failed or session expired. Run 'bwv unlock'."})
		}
		var all []bwItem
		_ = json.Unmarshal(out, &all)
		matches := []bwItem{}
		for _, x := range all {
			if x.Type == 1 {
				matches = append(matches, x)
			}
		}
		if len(matches) != 1 {
			pluginReply(map[string]any{"success": false, "userMessage": fmt.Sprintf("Found %d items for query; pass exact UUID via 'bwv match' or 'bwv search'.", len(matches))})
		}
		it = matches[0]
	}
	if it.Login == nil || it.Login.Username == "" || it.Login.Password == "" {
		pluginReply(map[string]any{"success": false, "userMessage": "Bitwarden item is missing username or password."})
	}
	cred := map[string]any{
		"username": it.Login.Username,
		"password": it.Login.Password,
	}
	targetURL := req.Request.URL
	if targetURL == "" {
		for _, u := range it.Login.URIs {
			if u.URI != "" {
				targetURL = u.URI
				break
			}
		}
	}
	if targetURL != "" {
		cred["url"] = targetURL
	}
	pluginReply(map[string]any{"success": true, "credential": cred})
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: bwv <cmd>
  status                       vault & SMS DB status (JSON)
  unlock | lock | sync         manage BW_SESSION in macOS Keychain
  match <url>                  metadata-only login candidates for URL
  search <query>               metadata-only search (no secrets)
  cards [--all]                metadata-only card list (last4, exp)
  totp --id <uuid> [-r]        local RFC 6238 TOTP (free, no Premium)
  sms [seconds] [-r]           recent OTP codes from Messages chat.db
  add-uri --id <uuid> <url>    safely append Host URI (with 0600 backup)
  plugin                       stdio JSON provider (credential.read, pin.resolve)
`)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		usage()
		if len(args) == 0 {
			os.Exit(64)
		}
		return
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "status":
		cmdStatus()
	case "unlock":
		cmdUnlock()
	case "lock":
		cmdLock()
	case "sync":
		bwMust([]string{"sync"}, true, "")
		n := refreshMaskCache()
		jout(map[string]any{"ok": true, "cached_secrets": n})
	case "mask":
		refresh := false
		for _, a := range rest {
			if a == "--refresh" {
				refresh = true
			}
		}
		cmdMask(refresh)
	case "match":
		if len(rest) < 1 {
			fail("usage: bwv match <url>", 64)
		}
		cmdMatch(rest[0])
	case "search":
		if len(rest) < 1 {
			fail("usage: bwv search <query>", 64)
		}
		cmdSearch(strings.Join(rest, " "))
	case "cards":
		all := false
		for _, a := range rest {
			if a == "--all" {
				all = true
			}
		}
		cmdCards(all)
	case "totp":
		raw := false
		id := ""
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "-r", "--raw":
				raw = true
			case "--id":
				if i+1 < len(rest) {
					id = rest[i+1]
					i++
				}
			default:
				id = rest[i]
			}
		}
		cmdTOTP(id, raw)
	case "sms", "otp":
		raw := false
		secs := 180
		for _, a := range rest {
			if a == "-r" || a == "--raw" {
				raw = true
			} else if n, err := strconv.Atoi(a); err == nil {
				secs = n
			}
		}
		if cmd == "otp" {
			cmdOTP(secs, raw)
		} else {
			cmdSMS(secs, raw)
		}
	case "add-uri":
		force := false
		id, u := "", ""
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case "--force":
				force = true
			case "--id":
				if i+1 < len(rest) {
					id = rest[i+1]
					i++
				}
			default:
				if u == "" {
					u = rest[i]
				}
			}
		}
		cmdAddURI(id, u, force)
	case "plugin":
		cmdPlugin()
	default:
		fail("unknown command: "+cmd, 64)
	}
}
