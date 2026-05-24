package olcrtc

import (
	"strings"
	"testing"
)

const sampleKey = "d823fa01cb3e0609b67322f7cf984c4ee2e4ce2e294936fc24ef38c9e59f4799"

func TestParse_WBStreamDataChannel(t *testing.T) {
	uri := "olcrtc://wbstream?datachannel@room-01#" + sampleKey + "$RU / olc free sub / IPv6"
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Auth != "wbstream" {
		t.Errorf("auth=%q want wbstream", p.Auth)
	}
	if p.Transport != "datachannel" {
		t.Errorf("transport=%q want datachannel", p.Transport)
	}
	if p.RoomID != "room-01" {
		t.Errorf("roomID=%q want room-01", p.RoomID)
	}
	if p.KeyHex != sampleKey {
		t.Errorf("keyHex=%q want sample", p.KeyHex)
	}
	if p.MIMO != "RU / olc free sub / IPv6" {
		t.Errorf("mimo=%q", p.MIMO)
	}
	if len(p.Payload) != 0 {
		t.Errorf("payload should be empty, got %v", p.Payload)
	}
	if len(p.ClientID) != 16 {
		t.Errorf("clientID malformed: %q", p.ClientID)
	}
	if p.Hash == "" {
		t.Errorf("hash empty")
	}
}

func TestParse_WBStreamVP8WithPayload(t *testing.T) {
	uri := "olcrtc://wbstream?vp8channel<vp8-fps=60&vp8-batch=64>@room-01#" + sampleKey + "$RU"
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Transport != "vp8channel" {
		t.Errorf("transport=%q", p.Transport)
	}
	if p.Payload["vp8-fps"] != "60" {
		t.Errorf("payload vp8-fps=%q", p.Payload["vp8-fps"])
	}
	if p.Payload["vp8-batch"] != "64" {
		t.Errorf("payload vp8-batch=%q", p.Payload["vp8-batch"])
	}
}

func TestParse_JitsiWithFullRoomURL(t *testing.T) {
	uri := "olcrtc://jitsi?datachannel@https://meet.cryptopro.ru/myroom#" + sampleKey + "$RU"
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Auth != "jitsi" {
		t.Errorf("auth=%q", p.Auth)
	}
	if p.RoomID != "https://meet.cryptopro.ru/myroom" {
		t.Errorf("roomID=%q", p.RoomID)
	}
}

func TestParse_SeiChannelNoMimo(t *testing.T) {
	uri := "olcrtc://wbstream?seichannel<fps=60&batch=64&frag=900&ack-ms=2000>@room-01#" + sampleKey
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Transport != "seichannel" {
		t.Errorf("transport=%q", p.Transport)
	}
	if p.Payload["ack-ms"] != "2000" {
		t.Errorf("ack-ms=%q", p.Payload["ack-ms"])
	}
	if p.MIMO != "" {
		t.Errorf("expected empty MIMO, got %q", p.MIMO)
	}
}

func TestParse_TelemostVideoChannel(t *testing.T) {
	uri := "olcrtc://telemost?videochannel<video-w=1080&video-h=1080&video-fps=60&video-bitrate=5000k&video-hw=none&video-codec=qrcode>@room-01#" + sampleKey + "$MIMO"
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Auth != "telemost" {
		t.Errorf("auth=%q", p.Auth)
	}
	if p.Payload["video-w"] != "1080" {
		t.Errorf("video-w=%q", p.Payload["video-w"])
	}
	if p.Payload["video-bitrate"] != "5000k" {
		t.Errorf("video-bitrate=%q", p.Payload["video-bitrate"])
	}
}

func TestParse_BadKeyLength(t *testing.T) {
	uri := "olcrtc://wbstream?datachannel@room-01#abcdef"
	_, err := Parse(uri)
	if err == nil || !strings.Contains(err.Error(), "64 hex") {
		t.Errorf("expected key length error, got %v", err)
	}
}

func TestParse_BadKeyHex(t *testing.T) {
	bad := strings.Repeat("z", 64)
	uri := "olcrtc://wbstream?datachannel@room-01#" + bad
	_, err := Parse(uri)
	if err == nil || !strings.Contains(err.Error(), "valid hex") {
		t.Errorf("expected hex error, got %v", err)
	}
}

func TestParse_MissingTransport(t *testing.T) {
	uri := "olcrtc://wbstream@room-01#" + sampleKey
	_, err := Parse(uri)
	if err == nil {
		t.Errorf("expected error for missing '?'")
	}
}

func TestParse_MissingScheme(t *testing.T) {
	_, err := Parse("vless://example.com")
	if err == nil {
		t.Errorf("expected scheme error")
	}
}

func TestDeriveClientID_Deterministic(t *testing.T) {
	a := deriveClientID("jitsi", "room-1", sampleKey)
	b := deriveClientID("jitsi", "room-1", sampleKey)
	if a != b {
		t.Errorf("clientID not deterministic: %s vs %s", a, b)
	}
	c := deriveClientID("jitsi", "room-2", sampleKey)
	if a == c {
		t.Errorf("clientID should differ across rooms")
	}
}

func TestSentinelHost_HasHashAndSuffix(t *testing.T) {
	uri := "olcrtc://jitsi?datachannel@room-99#" + sampleKey
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	host := p.SentinelHost()
	if !strings.HasSuffix(host, SentinelHostSuffix) {
		t.Errorf("sentinel host=%q has no expected suffix", host)
	}
	if !strings.HasPrefix(host, p.Hash) {
		t.Errorf("sentinel host=%q must start with profile hash %q", host, p.Hash)
	}
}

func TestRegistry_RegisterGetClear(t *testing.T) {
	r := New()
	uri := "olcrtc://jitsi?datachannel@room-x#" + sampleKey
	p, err := Parse(uri)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r.Register(p)
	if got := r.Get(p.Hash); got == nil || got.Auth != "jitsi" {
		t.Errorf("registered profile not found correctly")
	}
	if snap := r.Snapshot(); len(snap) != 1 {
		t.Errorf("snapshot len=%d, want 1", len(snap))
	}
	r.Clear()
	if r.Get(p.Hash) != nil {
		t.Errorf("Clear() did not remove profile")
	}
}
