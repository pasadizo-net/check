package capture

import (
	"net"
	"sync"
)

// Recorder is a net.Conn that keeps a copy of the first bytes read from it.
type Recorder struct {
	net.Conn

	mu    sync.Mutex
	buf   []byte
	limit int
	info  *Conn
}

func newRecorder(c net.Conn, info *Conn) *Recorder {
	return &Recorder{Conn: c, limit: recordLimit, info: info} //nolint:exhaustruct_v5 // mu and buf start empty.
}

// Read reads from the connection and records up to the limit.
func (r *Recorder) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 {
		r.mu.Lock()
		if room := r.limit - len(r.buf); room > 0 {
			r.buf = append(r.buf, p[:min(n, room)]...)
		}
		r.mu.Unlock()
	}

	return n, err //nolint:wrapcheck // a net.Conn must return the underlying error unchanged (io.EOF).
}

// Snapshot returns a copy of the recorded bytes.
func (r *Recorder) Snapshot() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]byte(nil), r.buf...)
}

// Info returns the connection information this recorder belongs to.
func (r *Recorder) Info() *Conn { return r.info }
