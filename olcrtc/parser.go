// Package olcrtc parses olcrtc:// URIs as described in
// https://github.com/openlibrecommunity/olcrtc/blob/master/docs/uri.md
// and tracks parsed profiles so a higher-level lifecycle manager can boot
// one olcrtc daemon per profile and rewrite generated sing-box outbounds.
package olcrtc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// SentinelHostSuffix is the synthetic host suffix used as a marker inside the
// SOCKS outbound this package emits. The lifecycle manager scans sing-box
// outbounds for "<hash>.olcrtc.invalid" host values to discover which profiles
// need a daemon spawned.
const SentinelHostSuffix = ".olcrtc.invalid"

// Profile is the parsed representation of an olcrtc:// URI.
type Profile struct {
	Hash      string
	Auth      string
	Transport string
	RoomID    string
	KeyHex    string
	MIMO      string
	ClientID  string
	Payload   map[string]string
}

// SentinelHost returns the synthetic hostname placed into the SOCKS outbound
// for this profile; the lifecycle manager matches on this prefix later.
func (p *Profile) SentinelHost() string {
	return p.Hash + SentinelHostSuffix
}

// Parse parses a single olcrtc:// URI. It accepts both the bare and the
// payload-bearing variants documented in docs/uri.md.
func Parse(input string) (*Profile, error) {
	if !strings.HasPrefix(input, "olcrtc://") {
		return nil, errors.New("olcrtc: bad scheme")
	}
	body := strings.TrimPrefix(input, "olcrtc://")

	p := &Profile{Payload: map[string]string{}}

	qIdx := strings.IndexByte(body, '?')
	if qIdx < 0 {
		return nil, errors.New("olcrtc: '?' expected after auth")
	}
	p.Auth = strings.TrimSpace(body[:qIdx])
	rest := body[qIdx+1:]

	atIdx := strings.IndexByte(rest, '@')
	if atIdx < 0 {
		return nil, errors.New("olcrtc: '@' expected before roomID")
	}
	transportBlock := rest[:atIdx]
	rest = rest[atIdx+1:]

	if lt := strings.IndexByte(transportBlock, '<'); lt >= 0 {
		gt := strings.LastIndexByte(transportBlock, '>')
		if gt < lt {
			return nil, errors.New("olcrtc: unclosed payload '<...>'")
		}
		p.Transport = strings.TrimSpace(transportBlock[:lt])
		for _, kv := range strings.Split(transportBlock[lt+1:gt], "&") {
			if eq := strings.IndexByte(kv, '='); eq > 0 {
				k, _ := url.QueryUnescape(kv[:eq])
				v, _ := url.QueryUnescape(kv[eq+1:])
				p.Payload[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	} else {
		p.Transport = strings.TrimSpace(transportBlock)
	}

	hashIdx := strings.IndexByte(rest, '#')
	if hashIdx < 0 {
		return nil, errors.New("olcrtc: '#' expected before encryption key")
	}
	p.RoomID = rest[:hashIdx]
	rest = rest[hashIdx+1:]

	if dollarIdx := strings.IndexByte(rest, '$'); dollarIdx >= 0 {
		p.KeyHex = rest[:dollarIdx]
		p.MIMO = rest[dollarIdx+1:]
	} else {
		p.KeyHex = rest
	}

	p.Auth = strings.ToLower(p.Auth)
	p.Transport = strings.ToLower(p.Transport)
	p.KeyHex = strings.ToLower(strings.TrimSpace(p.KeyHex))

	if p.Auth == "" {
		return nil, errors.New("olcrtc: empty auth provider")
	}
	if p.Transport == "" {
		return nil, errors.New("olcrtc: empty transport")
	}
	if p.RoomID == "" {
		return nil, errors.New("olcrtc: empty roomID")
	}
	if len(p.KeyHex) != 64 {
		return nil, fmt.Errorf("olcrtc: encryption key must be 64 hex chars, got %d", len(p.KeyHex))
	}
	if _, err := hex.DecodeString(p.KeyHex); err != nil {
		return nil, fmt.Errorf("olcrtc: encryption key is not valid hex: %w", err)
	}

	p.ClientID = deriveClientID(p.Auth, p.RoomID, p.KeyHex)
	p.Hash = hashURI(input)
	return p, nil
}

func deriveClientID(auth, roomID, keyHex string) string {
	sum := sha256.Sum256([]byte("olcrtc-client-id|" + auth + "|" + roomID + "|" + keyHex))
	return hex.EncodeToString(sum[:8])
}

func hashURI(input string) string {
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:10])
}
