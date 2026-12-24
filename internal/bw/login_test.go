package bw

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const fakeBW = `#!/bin/sh
echo "$@" >> "$FAKE_LOG"
case "$1" in
  status)
    echo '{"serverUrl":"https://fake.invalid","userEmail":"","status":"unauthenticated"}'
    ;;
  config|logout)
    exit 0
    ;;
  unlock)
    echo "unlocked-session"
    ;;
  login)
    case "$FAKE_MODE" in
      device)
        printf 'New device verification required. Enter OTP sent to login email: ' >&2
        read code
        echo >&2
        echo "got:$code" >> "$FAKE_LOG"
        if [ "$code" = "123456" ]; then
          echo '{"global_applicationId_appId":"app-1"}' > "$BITWARDENCLI_APPDATA_DIR/data.json"
          echo "device-session"
          exit 0
        fi
        echo "Invalid device code." >&2
        exit 1
        ;;
      twofa)
        method=""
        prev=""
        for a in "$@"; do
          if [ "$prev" = "--method" ]; then method="$a"; fi
          prev="$a"
        done
        if [ -z "$method" ]; then
          printf 'Two-step login method: ' >&2
          read ignored
          exit 1
        fi
        printf 'Two-step login code: ' >&2
        read code
        echo >&2
        echo "got:$code" >> "$FAKE_LOG"
        if [ "$code" = "654321" ] || [ "$code" = "111111" ]; then
          echo "twofa-session"
          exit 0
        fi
        echo "Invalid verification code." >&2
        exit 1
        ;;
      apikey)
        printf 'New device verification required. Enter OTP sent to login email: ' >&2
        read code
        echo >&2
        if [ "$code" = "123456" ]; then exit 0; fi
        echo "Invalid device code." >&2
        exit 1
        ;;
      plain)
        echo "plain-session"
        exit 0
        ;;
      apikey-ok)
        exit 0
        ;;
    esac
    echo "unexpected login" >&2
    exit 1
    ;;
esac
`

func newFakeClient(t *testing.T, mode string) (*Client, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake bw uses a shell script")
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("FAKE_MODE", mode)
	log := filepath.Join(t.TempDir(), "bw.log")
	t.Setenv("FAKE_LOG", log)
	bin := filepath.Join(t.TempDir(), "bw")
	if err := os.WriteFile(bin, []byte(fakeBW), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(bin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, log
}

func spawns(t *testing.T, log string) int {
	t.Helper()
	b, _ := os.ReadFile(log)
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "login ") {
			n++
		}
	}
	return n
}

func TestLoginDeviceVerificationUsesSameProcess(t *testing.T) {
	c, log := newFakeClient(t, "device")
	req := LoginRequest{Server: "https://fake.invalid", Email: "me@example.com", Password: "pw"}

	err := c.Login(req)
	var ts *TwoStepError
	if !errors.As(err, &ts) || ts.Stage != "code" || ts.Kind != "device" {
		t.Fatalf("first login: got %#v", err)
	}
	if c.Unlocked() {
		t.Fatal("unlocked before the device code was entered")
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes before code, want 1", n)
	}

	req.Code = "123456"
	if err := c.Login(req); err != nil {
		t.Fatalf("second login: %v", err)
	}
	if !c.Unlocked() || c.session != "device-session" {
		t.Fatalf("not unlocked: session %q", c.session)
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("code triggered a new login process (%d total), want the waiting one", n)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "got:123456") {
		t.Fatalf("code not passed to CLI: %s", b)
	}
}

func TestLoginMethodThenEmail(t *testing.T) {
	c, log := newFakeClient(t, "twofa")
	req := LoginRequest{Server: "https://fake.invalid", Email: "me@example.com", Password: "pw"}

	err := c.Login(req)
	var ts *TwoStepError
	if !errors.As(err, &ts) || ts.Stage != "method" {
		t.Fatalf("first login: got %#v", err)
	}
	req.Method = "1"
	err = c.Login(req)
	if !errors.As(err, &ts) || ts.Stage != "code" || ts.Kind != "email" {
		t.Fatalf("method login: got %#v", err)
	}
	if n := spawns(t, log); n != 2 {
		t.Fatalf("spawned %d login processes, want 2", n)
	}
	req.Code = "654321"
	if err := c.Login(req); err != nil {
		t.Fatalf("code login: %v", err)
	}
	if c.session != "twofa-session" {
		t.Fatalf("session %q", c.session)
	}
	if n := spawns(t, log); n != 2 {
		t.Fatalf("spawned %d login processes, want 2", n)
	}
}

func TestLoginMethodAndCodeInOneRequest(t *testing.T) {
	c, log := newFakeClient(t, "twofa")
	req := LoginRequest{Server: "https://fake.invalid", Email: "me@example.com", Password: "pw", Method: "0", Code: "111111"}
	if err := c.Login(req); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.session != "twofa-session" {
		t.Fatalf("session %q", c.session)
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes, want 1", n)
	}
}

func TestLoginWrongCode(t *testing.T) {
	c, log := newFakeClient(t, "device")
	req := LoginRequest{Server: "https://fake.invalid", Email: "me@example.com", Password: "pw"}
	if err := c.Login(req); err == nil {
		t.Fatal("expected prompt")
	}
	req.Code = "000000"
	err := c.Login(req)
	if err == nil || err.Error() != "Invalid device code." {
		t.Fatalf("wrong code error = %v", err)
	}
	if c.Unlocked() {
		t.Fatal("unlocked with a wrong code")
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes, want 1", n)
	}
	// The dead attempt is gone; a fresh try starts a new process and can succeed.
	req.Code = "123456"
	if err := c.Login(req); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if c.session != "device-session" || spawns(t, log) != 2 {
		t.Fatalf("retry did not start a fresh login: session %q, spawns %d", c.session, spawns(t, log))
	}
}

func TestLoginPlainPassword(t *testing.T) {
	c, log := newFakeClient(t, "plain")
	req := LoginRequest{Server: "https://fake.invalid", Email: "me@example.com", Password: "pw"}
	if err := c.Login(req); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.session != "plain-session" {
		t.Fatalf("session %q", c.session)
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes, want 1", n)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "login me@example.com --passwordenv BITMERGER_PW --raw") {
		t.Fatalf("unexpected login args: %s", b)
	}
}

func TestLoginPlainAPIKey(t *testing.T) {
	c, log := newFakeClient(t, "apikey-ok")
	req := LoginRequest{Server: "https://fake.invalid", ClientID: "user.abc", ClientSecret: "secret", Password: "pw"}
	if err := c.Login(req); err != nil {
		t.Fatalf("login: %v", err)
	}
	if c.session != "unlocked-session" {
		t.Fatalf("session %q", c.session)
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes, want 1", n)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "login --apikey") || !strings.Contains(string(b), "unlock --passwordenv BITMERGER_PW --raw") {
		t.Fatalf("unexpected api key commands: %s", b)
	}
}

func TestLoginValidation(t *testing.T) {
	tests := []struct {
		name string
		req  LoginRequest
		want string
	}{
		{"no email", LoginRequest{Password: "pw"}, "Email address is required."},
		{"blank email", LoginRequest{Email: "   ", Password: "pw"}, "Email address is required."},
		{"no password", LoginRequest{Email: "me@example.com"}, "Master password is required."},
		{"no client secret", LoginRequest{ClientID: "user.abc", Password: "pw"}, "client_secret is required."},
		{"blank client id", LoginRequest{ClientID: "  ", ClientSecret: "s", Password: "pw"}, "client_id is required."},
		{"apikey no password", LoginRequest{ClientID: "user.abc", ClientSecret: "s"}, "Master password is required."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, log := newFakeClient(t, "plain")
			err := c.Login(tt.req)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if c.Unlocked() {
				t.Fatal("unlocked")
			}
			if _, err := os.Stat(log); err == nil {
				t.Fatalf("CLI was started for an invalid request")
			}
		})
	}
}

func TestLoginAPIKeyDeviceVerification(t *testing.T) {
	c, log := newFakeClient(t, "apikey")
	req := LoginRequest{Server: "https://fake.invalid", ClientID: "user.abc", ClientSecret: "secret", Password: "pw"}
	err := c.Login(req)
	var ts *TwoStepError
	if !errors.As(err, &ts) || ts.Stage != "code" || ts.Kind != "device" {
		t.Fatalf("first login: got %#v", err)
	}
	req.Code = "123456"
	if err := c.Login(req); err != nil {
		t.Fatalf("code login: %v", err)
	}
	if c.session != "unlocked-session" {
		t.Fatalf("session %q, want unlock result", c.session)
	}
	if n := spawns(t, log); n != 1 {
		t.Fatalf("spawned %d login processes, want 1", n)
	}
}
