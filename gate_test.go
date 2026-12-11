package authkit_test

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/relloyd/authkit"
)

const gateHost = "admin.example.test"

// gateApp is the test app with own login and the gate authenticator for
// gateHost, mapping gate user "ada" to ada@example.test.
func gateApp(t *testing.T) *app {
	t.Helper()
	return newApp(t, func(cfg *authkit.Config, _ *app) {
		cfg.Gate = &authkit.GateConfig{
			Hosts: []string{"Admin.Example.Test"},
			Users: map[string]string{"ada": " Ada@Example.Test ", "ghost": "ghost@example.test"},
		}
	})
}

// gateCall is an API call with the Host header set, as the gate sends it.
func (b *browser) gateCall(host, path string, headers ...string) hop {
	b.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, b.a.srv.URL+path, nil)
	req.Host = host
	req.Header.Set("Accept", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	hops := b.do(req)
	return hops[len(hops)-1]
}

func (a *app) createUser(email string, roles ...string) *authkit.User {
	a.t.Helper()
	u, err := a.store.CreateUser(context.Background(), email, "", roles)
	if err != nil {
		a.t.Fatal(err)
	}
	return u
}

// A mapped gate user on the gate's host is their existing account, with its
// roles, and nothing is written: no new account, no identity.
func TestGateSignsInAMappedUser(t *testing.T) {
	a := gateApp(t)
	a.createUser("ada@example.test", "admin")
	b := a.browser()
	for _, host := range []string{gateHost, "ADMIN.example.test:443", gateHost + "."} {
		got := b.gateCall(host, "/api/admin", authkit.GateHeader, "ada")
		if got.Status != http.StatusOK || !strings.Contains(got.Body, "email=ada@example.test roles=admin") {
			t.Errorf("host %q: = %d %q, want ada as admin", host, got.Status, got.Body)
		}
	}
	if n := a.count("authkit_users"); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
	if n := a.count("authkit_identities"); n != 0 {
		t.Errorf("identities = %d, want 0: the gate links nothing", n)
	}
}

// On any host the gate doesn't sign in for, the header is someone else's
// claim: it is ignored (and logged), and the request is signed out.
func TestGateHeaderIgnoredOnOtherHosts(t *testing.T) {
	a := gateApp(t)
	a.createUser("ada@example.test", "admin")
	b := a.browser()
	for _, host := range []string{"app.example.test", "admin.example.test.evil.example", "example.test"} {
		if got := b.gateCall(host, "/api/admin", authkit.GateHeader, "ada"); got.Status != http.StatusUnauthorized {
			t.Errorf("host %q: = %d %q, want 401", host, got.Status, got.Body)
		}
	}
	if !strings.Contains(a.logs.String(), "ignored the gate's user header on a host the gate doesn't sign in for") {
		t.Error("ignoring the header was not logged")
	}
}

// A gate user who isn't in Users is refused, not signed up.
func TestGateRefusesAnUnmappedUser(t *testing.T) {
	a := gateApp(t)
	a.createUser("ada@example.test", "admin")
	got := a.browser().gateCall(gateHost, "/api/thing", authkit.GateHeader, "mallory")
	if got.Status != http.StatusForbidden {
		t.Errorf("unmapped gate user = %d %q, want 403", got.Status, got.Body)
	}
	if !strings.Contains(a.logs.String(), "refused a gate user with no account mapping") {
		t.Error("the refusal was not logged")
	}
	if n := a.count("authkit_users"); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
}

// A mapping to an account that doesn't exist is refused, even when the
// sign-up policy is open: the gate never creates accounts.
func TestGateRefusesAMappingWithoutAnAccount(t *testing.T) {
	a := gateApp(t) // the test app's sign-up policy is open
	got := a.browser().gateCall(gateHost, "/api/thing", authkit.GateHeader, "ghost")
	if got.Status != http.StatusForbidden {
		t.Errorf("gate user without an account = %d %q, want 403", got.Status, got.Body)
	}
	if !strings.Contains(a.logs.String(), "refused a gate user whose account doesn't exist") {
		t.Error("the refusal was not logged")
	}
	if n := a.count("authkit_users"); n != 0 {
		t.Errorf("users = %d, want 0", n)
	}
}

func TestGateRefusesADisabledUser(t *testing.T) {
	a := gateApp(t)
	ada := a.createUser("ada@example.test", "admin")
	if err := a.store.SetDisabled(context.Background(), ada.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := a.browser().gateCall(gateHost, "/api/thing", authkit.GateHeader, "ada"); got.Status != http.StatusForbidden {
		t.Errorf("disabled gate user = %d %q, want 403", got.Status, got.Body)
	}
}

// The role check still applies: a mapped user without the role is refused.
func TestGateUserNeedsTheRole(t *testing.T) {
	a := gateApp(t)
	a.createUser("ada@example.test")
	b := a.browser()
	if got := b.gateCall(gateHost, "/api/thing", authkit.GateHeader, "ada"); got.Status != http.StatusOK {
		t.Errorf("signed-in route = %d %q, want 200", got.Status, got.Body)
	}
	if got := b.gateCall(gateHost, "/api/admin", authkit.GateHeader, "ada"); got.Status != http.StatusForbidden {
		t.Errorf("admin route without the role = %d %q, want 403", got.Status, got.Body)
	}
}

// Without the header, the gate's host falls through to the other
// authenticators: here, signed out.
func TestGateHostWithoutHeaderIsSignedOut(t *testing.T) {
	a := gateApp(t)
	a.createUser("ada@example.test", "admin")
	if got := a.browser().gateCall(gateHost, "/api/thing"); got.Status != http.StatusUnauthorized {
		t.Errorf("gate host without the header = %d %q, want 401", got.Status, got.Body)
	}
}

func TestNewRefusesBadGateConfig(t *testing.T) {
	store, _ := newStore(t)
	users := map[string]string{"ada": "ada@example.test"}
	cases := []struct {
		name string
		gate *authkit.GateConfig
		dev  bool
		want string // substring of the error; "" means accepted
	}{
		{"gate alone", &authkit.GateConfig{Hosts: []string{"admin.example.com"}, Users: users}, false, ""},
		{"no hosts", &authkit.GateConfig{Users: users}, false, "needs Hosts and Users"},
		{"no users", &authkit.GateConfig{Hosts: []string{"admin.example.com"}}, false, "needs Hosts and Users"},
		{"host with a port", &authkit.GateConfig{Hosts: []string{"admin.example.com:443"}, Users: users}, false, "not a host name"},
		{"host with a scheme", &authkit.GateConfig{Hosts: []string{"https://admin.example.com"}, Users: users}, false, "not a host name"},
		{"single-label host", &authkit.GateConfig{Hosts: []string{"localhost"}, Users: users}, false, "not a host name"},
		{"bad user ID", &authkit.GateConfig{Hosts: []string{"admin.example.com"}, Users: map[string]string{"a b": "ada@example.test"}}, false, "letters, digits"},
		{"not an email", &authkit.GateConfig{Hosts: []string{"admin.example.com"}, Users: map[string]string{"ada": "ada"}}, false, "not an email address"},
		{"with dev", &authkit.GateConfig{Hosts: []string{"admin.example.com"}, Users: users}, true, "DevUser cannot be combined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := authkit.Config{Store: store, Gate: tc.gate, Logger: slog.New(slog.DiscardHandler)}
			if tc.dev {
				cfg.DevUser = &authkit.DevUser{Email: "dev@example.test"}
			}
			_, err := authkit.New(cfg)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestConfigFromEnvGate(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cfg, err := authkit.ConfigFromEnv(env("AUTH_MODE", "gate",
		"AUTH_GATE_HOSTS", "admin.example.com, ops.example.com",
		"AUTH_GATE_USERS", "ada=ada@example.test, grace = grace@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gate == nil || len(cfg.Gate.Hosts) != 2 || cfg.Gate.Users["grace"] != "grace@example.test" || len(cfg.Gate.Users) != 2 {
		t.Errorf("gate = %+v", cfg.Gate)
	}
	if len(cfg.Providers) != 0 || cfg.Access != nil {
		t.Error("gate mode enabled another authenticator")
	}
	store, _ := newStore(t)
	cfg.Store = store
	if _, err := authkit.New(cfg); err != nil {
		t.Errorf("New rejected the env config: %v", err)
	}

	bad := map[string][]string{
		"gate without hosts": {"AUTH_MODE", "gate", "AUTH_GATE_USERS", "ada=ada@example.test"},
		"gate without users": {"AUTH_MODE", "gate", "AUTH_GATE_HOSTS", "admin.example.com"},
		"entry without =":    {"AUTH_MODE", "gate", "AUTH_GATE_HOSTS", "admin.example.com", "AUTH_GATE_USERS", "ada"},
		"empty email":        {"AUTH_MODE", "gate", "AUTH_GATE_HOSTS", "admin.example.com", "AUTH_GATE_USERS", "ada="},
		"user twice":         {"AUTH_MODE", "gate", "AUTH_GATE_HOSTS", "admin.example.com", "AUTH_GATE_USERS", "ada=a@example.test,ada=b@example.test"},
		"gate with dev":      {"AUTH_MODE", "gate,dev", "AUTH_DEV_USER", "dev@example.test"},
	}
	for name, kv := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := authkit.ConfigFromEnv(env(kv...)); err == nil {
				t.Error("no error")
			}
		})
	}
}
