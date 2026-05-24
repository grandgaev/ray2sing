package olcrtc

import "sync"

// Registry is a thread-safe map of parsed Profiles keyed by their stable
// Hash. The lifecycle manager in hiddify-core/v2/hcore consumes a Snapshot()
// of this registry after URI parsing finishes, boots one olcrtc daemon per
// profile, allocates a local SOCKS5 port for each, and rewrites the matching
// outbound in the sing-box config to point at 127.0.0.1:<port>.
type Registry struct {
	mu       sync.Mutex
	profiles map[string]*Profile
}

// Default is the package-level registry populated by Parse callers that want
// downstream lifecycle integration; tests and isolated parsers can create
// their own Registry to avoid global state pollution.
var Default = New()

func New() *Registry {
	return &Registry{profiles: map[string]*Profile{}}
}

func (r *Registry) Register(p *Profile) {
	if p == nil || p.Hash == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.profiles[p.Hash] = p
}

func (r *Registry) Get(hash string) *Profile {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.profiles[hash]
}

func (r *Registry) Snapshot() []*Profile {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Profile, 0, len(r.profiles))
	for _, p := range r.profiles {
		out = append(out, p)
	}
	return out
}

func (r *Registry) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.profiles = map[string]*Profile{}
}
