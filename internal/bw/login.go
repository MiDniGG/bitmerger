package bw

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// TwoStepError means the CLI is waiting for more input from the user. Stage is
// "method" when the account offers several two-step methods and one has to be
// chosen first, or "code" when the CLI is already waiting for a code. Kind
// names what the code is for: "device" for Bitwarden's new-device
// verification, "email", "authenticator", "yubikey" or "" when unknown.
type TwoStepError struct {
	Stage   string
	Kind    string
	Message string
}

func (e *TwoStepError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return ErrTwoStep.Error()
}

// Unwrap keeps errors.Is(err, ErrTwoStep) working.
func (e *TwoStepError) Unwrap() error { return ErrTwoStep }

var (
	// ErrTwoStep means the server wants a two-step code.
	ErrTwoStep = errors.New("two-step login required")

	// ErrLoginTimeout means the CLI did not answer in time.
	ErrLoginTimeout = errors.New("login timed out")
)

type promptKind int

const (
	promptMethod promptKind = iota + 1
	promptTwoFactor
	promptDevice
)

// The CLI writes these prompts to stderr while waiting on stdin. Prompts are
// matched by text because the CLI has no machine-readable mode for them.
var promptMarkers = []struct {
	kind   promptKind
	marker string
}{
	{promptDevice, "New device verification required"},
	{promptMethod, "Two-step login method:"},
	{promptTwoFactor, "Two-step login code:"},
}

type pendingLogin struct {
	proc   *loginProc
	email  string
	method string
	apikey bool
	timer  *time.Timer
}

func (p *pendingLogin) stop() {
	if p.timer != nil {
		p.timer.Stop()
	}
	p.proc.stop()
}

type loginProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser

	mu       sync.Mutex
	stderr   bytes.Buffer
	scanPos  int
	reported map[promptKind]bool
	events   chan promptKind

	out lockedBuffer

	done    chan struct{}
	waitErr error
	once    sync.Once
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Write receives the CLI's stderr, scans it for prompts and forwards the
// bytes unchanged so the raw text stays available for error messages.
func (p *loginProc) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, _ = p.stderr.Write(b)
	p.scanLocked()
	return len(b), nil
}

func (p *loginProc) scanLocked() {
	text := p.stderr.String()
	for p.scanPos < len(text) {
		best, bestLen := -1, 0
		var kind promptKind
		for _, m := range promptMarkers {
			if i := strings.Index(text[p.scanPos:], m.marker); i >= 0 {
				at := p.scanPos + i
				if best < 0 || at < best {
					best, bestLen, kind = at, len(m.marker), m.kind
				}
			}
		}
		if best < 0 {
			break
		}
		p.scanPos = best + bestLen
		if p.reported[kind] {
			continue
		}
		p.reported[kind] = true
		select {
		case p.events <- kind:
		default:
		}
	}
}

// loginEnv is the environment for an interactive login. The CLI must be able
// to prompt on stdin; BW_NOINTERACTION=true would make it fail with
// "Code is required." for new-device verification and two-step login codes.
func loginEnv(dataDir string, extra ...string) []string {
	drop := map[string]bool{
		"BITWARDENCLI_APPDATA_DIR": true, "BW_NOINTERACTION": true, "BW_SESSION": true,
		"NODE_OPTIONS": true, "BITMERGER_PW": true, "BW_CLIENTID": true, "BW_CLIENTSECRET": true,
	}
	env := make([]string, 0, len(os.Environ())+4+len(extra))
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i >= 0 && drop[kv[:i]] {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "BITWARDENCLI_APPDATA_DIR="+dataDir, "NODE_OPTIONS=", "BW_NOINTERACTION=false")
	return append(env, extra...)
}

func startLoginProc(bin, dataDir string, extraEnv, args []string) (*loginProc, error) {
	p := &loginProc{
		reported: map[promptKind]bool{},
		events:   make(chan promptKind, len(promptMarkers)),
		done:     make(chan struct{}),
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = loginEnv(dataDir, extraEnv...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = &p.out
	cmd.Stderr = p
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p.cmd, p.stdin = cmd, stdin
	go func() {
		p.waitErr = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *loginProc) stop() {
	p.once.Do(func() {
		_ = p.stdin.Close()
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.done
	})
}

func (p *loginProc) writeCode(code string) error {
	code = strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(code))
	if code == "" {
		return errors.New("empty code")
	}
	_, err := io.WriteString(p.stdin, code+"\n")
	return err
}

func (p *loginProc) stdoutString() string { return strings.TrimSpace(p.out.String()) }

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// lastError extracts the CLI's error line from the interactive stderr, which
// also contains inquirer's prompt redraws and terminal control sequences.
func (p *loginProc) lastError() string {
	p.mu.Lock()
	raw := p.stderr.String()
	p.mu.Unlock()
	clean := ansi.ReplaceAllString(raw, "")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	lines := strings.Split(clean, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasPrefix(s, "? ") {
			continue
		}
		skip := false
		for _, m := range promptMarkers {
			if strings.Contains(s, m.marker) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		return s
	}
	if out := p.stdoutString(); out != "" {
		return out
	}
	if p.waitErr != nil {
		return p.waitErr.Error()
	}
	return "login failed"
}

func kindForMethod(method string) string {
	switch method {
	case "0":
		return "authenticator"
	case "1":
		return "email"
	case "3":
		return "yubikey"
	default:
		return ""
	}
}

func (c *Client) takePending() *pendingLogin {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pending
	c.pending = nil
	if p != nil && p.timer != nil {
		p.timer.Stop()
	}
	return p
}

func (c *Client) setPending(p *pendingLogin) {
	p.timer = time.AfterFunc(10*time.Minute, func() {
		c.mu.Lock()
		same := c.pending == p
		if same {
			c.pending = nil
		}
		c.mu.Unlock()
		if same {
			p.proc.stop()
		}
	})
	c.mu.Lock()
	old := c.pending
	c.pending = p
	c.mu.Unlock()
	if old != nil {
		old.stop()
	}
}

func (c *Client) startLogin(extraEnv, args []string) (*loginProc, error) {
	return startLoginProc(c.bin, c.dataDir, extraEnv, args)
}

// Login logs in and unlocks. With ClientID set it uses the personal API key.
// Two-step logins and Bitwarden's new-device verification are driven through
// the CLI's own interactive prompts: the CLI process stays alive while the UI
// asks for the code, so the code is checked against the same login attempt
// that requested it (a fresh process would trigger yet another email).
func (c *Client) Login(r LoginRequest) error {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()

	if p := c.takePending(); p != nil {
		// A code for the waiting login? Feed it to that process.
		if r.Code != "" && (p.apikey || p.email == "" || r.Email == "" || p.email == r.Email) {
			return c.driveLogin(p.proc, r, p.apikey, p.method, true)
		}
		p.stop()
	}

	// Validate before starting the interactive CLI: otherwise it would ask for
	// these itself on stdin and wait until the login timeout.
	if r.ClientID != "" {
		if strings.TrimSpace(r.ClientID) == "" {
			return errors.New("client_id is required.")
		}
		if r.ClientSecret == "" {
			return errors.New("client_secret is required.")
		}
		if r.Password == "" {
			return errors.New("Master password is required.")
		}
	} else {
		if strings.TrimSpace(r.Email) == "" {
			return errors.New("Email address is required.")
		}
		if r.Password == "" {
			return errors.New("Master password is required.")
		}
	}

	if st, err := c.Status(); err == nil && st.Status != "unauthenticated" {
		_, _ = c.run(nil, "logout")
	}
	if r.Server != "" {
		if _, err := c.run(nil, "config", "server", r.Server); err != nil {
			return err
		}
	}
	if r.ClientID != "" {
		env := []string{
			"BITMERGER_PW=" + r.Password,
			"BW_CLIENTID=" + r.ClientID,
			"BW_CLIENTSECRET=" + r.ClientSecret,
		}
		args := []string{"login", "--apikey"}
		if r.Method != "" {
			args = append(args, "--method", r.Method)
		}
		p, err := c.startLogin(env, args)
		if err != nil {
			return err
		}
		return c.driveLogin(p, r, true, r.Method, false)
	}
	args := []string{"login", r.Email, "--passwordenv", "BITMERGER_PW", "--raw"}
	if r.Method != "" {
		args = append(args, "--method", r.Method)
	}
	p, err := c.startLogin([]string{"BITMERGER_PW=" + r.Password}, args)
	if err != nil {
		return err
	}
	return c.driveLogin(p, r, false, r.Method, false)
}

// driveLogin waits for prompts from the CLI. When waiting is true the process
// is already paused at a code prompt from an earlier request, so the code is
// written right away; otherwise code is only used if the CLI asks before the
// request has to return to the UI.
func (c *Client) driveLogin(p *loginProc, r LoginRequest, apikey bool, method string, waiting bool) error {
	code := strings.TrimSpace(r.Code)
	if waiting && code != "" {
		if err := p.writeCode(code); err != nil {
			p.stop()
			return err
		}
		code = ""
	}
	for {
		timer := time.NewTimer(2 * time.Minute)
		select {
		case ev := <-p.events:
			timer.Stop()
			if p.doneClosed() {
				return c.finishLogin(p, r, apikey)
			}
			switch ev {
			case promptMethod:
				p.stop()
				return &TwoStepError{Stage: "method"}
			case promptTwoFactor, promptDevice:
				if code != "" {
					if err := p.writeCode(code); err != nil {
						p.stop()
						return err
					}
					code = ""
					continue
				}
				c.setPending(&pendingLogin{proc: p, email: r.Email, method: method, apikey: apikey})
				if ev == promptDevice {
					return &TwoStepError{Stage: "code", Kind: "device"}
				}
				return &TwoStepError{Stage: "code", Kind: kindForMethod(method)}
			}
		case <-p.done:
			timer.Stop()
			return c.finishLogin(p, r, apikey)
		case <-timer.C:
			p.stop()
			return ErrLoginTimeout
		}
	}
}

func (p *loginProc) doneClosed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (c *Client) finishLogin(p *loginProc, r LoginRequest, apikey bool) error {
	if p.waitErr != nil {
		return errors.New(p.lastError())
	}
	if apikey {
		key, err := c.run([]string{"BITMERGER_PW=" + r.Password}, "unlock", "--passwordenv", "BITMERGER_PW", "--raw")
		if err != nil {
			return err
		}
		c.setSession(key)
	} else {
		key := p.stdoutString()
		if key == "" {
			return errors.New("login failed: no session key returned")
		}
		c.setSession(key)
	}
	c.rememberDevice()
	return nil
}
