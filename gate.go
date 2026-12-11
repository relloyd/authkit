package authkit

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// GateHeader is the header cosmic-gate sets to the user it signed in, on its
// hosts behind single sign-on. The gate strips every X-Auth-* header a client
// sends, so the value is the gate's own, but only on requests that came
// through it: see GateConfig.
const GateHeader = "X-Auth-UID"

// GateConfig configures the cosmic-gate authenticator. cosmic-gate is a
// reverse proxy that runs its own sign-in and passes on who the user is. This
// authenticator maps the gate's user IDs to existing accounts. It never
// creates an account or an identity: an ID that isn't in Users, or whose
// account doesn't exist, is refused.
//
// The header is believed only on Hosts, and only if nothing but the gate can
// reach the app (a NetworkPolicy, say): the app must not be reachable by any
// other route that would pass a client's X-Auth-UID through.
type GateConfig struct {
	// Hosts are the hostnames the gate serves behind its sign-in for this
	// app, e.g. "admin.example.com". On any other host the header is ignored,
	// so a public hostname of the same app can't be signed in with it.
	Hosts []string
	// Users maps a gate user ID to the email address of the account it
	// signs in as, which then brings its roles. Every other ID is refused.
	Users map[string]string
}

// gateAuthenticator reads GateHeader on the gate's hosts.
type gateAuthenticator struct {
	k     *Kit
	hosts []string
	users map[string]string
}

var (
	gateHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	gateUIDRE  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,128}$`)
)

func newGateAuthenticator(k *Kit, cfg GateConfig) (*gateAuthenticator, error) {
	if len(cfg.Hosts) == 0 || len(cfg.Users) == 0 {
		return nil, errors.New("authkit: Gate needs Hosts and Users")
	}
	g := &gateAuthenticator{k: k, users: map[string]string{}}
	for _, h := range cfg.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if !gateHostRE.MatchString(h) {
			return nil, fmt.Errorf("authkit: Gate host %q is not a host name", h)
		}
		g.hosts = append(g.hosts, h)
	}
	for uid, email := range cfg.Users {
		if !gateUIDRE.MatchString(uid) {
			return nil, fmt.Errorf("authkit: Gate user ID %q: letters, digits and . _ @ - only", uid)
		}
		email = normEmail(email)
		if !strings.Contains(email, "@") {
			return nil, fmt.Errorf("authkit: Gate user %q maps to %q, which is not an email address", uid, email)
		}
		g.users[uid] = email
	}
	return g, nil
}

func (g *gateAuthenticator) Authenticate(r *http.Request) (*User, error) {
	uid := r.Header.Get(GateHeader)
	if uid == "" {
		return nil, ErrNoUser
	}
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if !slices.Contains(g.hosts, host) {
		// Not through the gate's sign-in: a client may have sent it.
		g.k.log.Warn("authkit: ignored the gate's user header on a host the gate doesn't sign in for", "host", host)
		return nil, ErrNoUser
	}
	email, ok := g.users[uid]
	if !ok {
		g.k.log.Warn("authkit: refused a gate user with no account mapping", "gate_user", uid)
		return nil, ErrSignUpClosed
	}
	u, err := g.k.store.UserByEmail(r.Context(), email)
	if errors.Is(err, ErrNotFound) {
		g.k.log.Warn("authkit: refused a gate user whose account doesn't exist", "gate_user", uid)
		return nil, ErrSignUpClosed
	}
	if err != nil {
		return nil, fmt.Errorf("authkit: load gate user: %w", err)
	}
	if u.Disabled {
		return nil, ErrUserDisabled
	}
	return u, nil
}
