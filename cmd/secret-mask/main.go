package main

import (
	"fmt"
	"io"
	"os"
	"regexp"
)

type rule struct {
	re   *regexp.Regexp
	repl string
}

var rules = []rule{
	// Private key blocks
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
	// GitHub tokens
	{regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`), "[REDACTED_GITHUB_TOKEN]"},
	// OpenAI / Anthropic / Stripe keys
	{regexp.MustCompile(`\b(sk-(?:proj-|ant-api\d+-|live_|test_)?[A-Za-z0-9_-]{20,})\b`), "[REDACTED_API_KEY]"},
	// AWS access key IDs
	{regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), "[REDACTED_AWS_KEY]"},
	// Slack tokens
	{regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`), "[REDACTED_SLACK_TOKEN]"},
	// Google API keys
	{regexp.MustCompile(`\b(AIza[0-9A-Za-z\-_]{35})\b`), "[REDACTED_GOOGLE_KEY]"},
	// JWTs
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), "[REDACTED_JWT]"},
	// URL query/hash tokens (access_token=, token=, api_key=, secret=)
	{regexp.MustCompile(`(?i)([?#&](?:access_token|id_token|refresh_token|api_key|apikey|token|secret)=)[^&#\s"']+`), `${1}[REDACTED]`},
	// Authorization: Bearer ...
	{regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*`), `${1}[REDACTED]`},
}

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "secret-mask: %v\n", err)
		os.Exit(1)
	}
	if len(data) == 0 {
		return
	}
	s := string(data)
	for _, r := range rules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	_, _ = os.Stdout.WriteString(s)
}
