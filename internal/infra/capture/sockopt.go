package capture

import "errors"

// ErrUnsupported is returned where the operating system does not offer the
// socket option (everything except Linux).
var ErrUnsupported = errors.New("capture: not supported on this operating system")

// TCPStats is the subset of the kernel's TCP_INFO that the checks use.
type TCPStats struct {
	RTTMillis    float64 `json:"rtt_ms"`
	RTTVarMillis float64 `json:"rttvar_ms"`
	MinRTTMillis float64 `json:"min_rtt_ms"`
	SndMSS       uint32  `json:"snd_mss"`
	RcvMSS       uint32  `json:"rcv_mss"`
	PMTU         uint32  `json:"pmtu"`
}
