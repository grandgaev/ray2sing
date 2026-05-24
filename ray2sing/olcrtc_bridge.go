package ray2sing

import (
	"github.com/hiddify/ray2sing/olcrtc"
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// OlcrtcSingbox parses an olcrtc:// URI via the dedicated olcrtc sub-package
// and returns a SOCKS outbound stub. The Server field carries a sentinel
// hostname ("<hash>.olcrtc.invalid"); the lifecycle manager in
// hiddify-core/v2/hcore rewrites it to 127.0.0.1:<port> just before sing-box
// starts. Profiles get registered into olcrtc.Default so the manager can
// later look them up by hash.
func OlcrtcSingbox(input string) (*T.Outbound, error) {
	p, err := olcrtc.Parse(input)
	if err != nil {
		return nil, err
	}
	olcrtc.Default.Register(p)

	displayName := p.MIMO
	if displayName == "" {
		displayName = p.Auth + "-" + p.Transport
	}

	opts := &T.SOCKSOutboundOptions{
		ServerOptions: T.ServerOptions{
			Server:     p.SentinelHost(),
			ServerPort: 0,
		},
	}
	return &T.Outbound{
		Type:    C.TypeSOCKS,
		Tag:     "olcrtc-" + displayName,
		Options: opts,
	}, nil
}
