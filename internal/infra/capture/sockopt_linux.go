//go:build linux

package capture

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux socket options for keeping the SYN of each accepted connection
// (linux/tcp.h). x/sys/unix does not name them.
const (
	tcpSaveSYN  = 27
	tcpSavedSYN = 28
)

// listenControl asks the kernel to keep the SYN of every connection accepted
// on the socket.
func listenControl(_, _ string, rc syscall.RawConn) error {
	var serr error

	err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, tcpSaveSYN, 1)
	})
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}

	if serr != nil {
		return fmt.Errorf("TCP_SAVE_SYN: %w", serr)
	}

	return nil
}

// savedSYN returns the SYN the kernel kept for c. The kernel hands it out
// once; later calls fail.
func savedSYN(c *net.TCPConn) ([]byte, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("syscall conn: %w", err)
	}

	// unix.GetsockoptString stops at the first NUL byte, and IP headers are
	// full of them, so call getsockopt directly.
	buf := make([]byte, savedSYNMax)
	size := uint32(savedSYNMax)

	var errno syscall.Errno

	err = rc.Control(func(fd uintptr) {
		//nolint:gosec // getsockopt takes raw pointers; buf and size outlive the call.
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, tcpSavedSYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	})
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}

	if errno != 0 {
		return nil, fmt.Errorf("TCP_SAVED_SYN: %w", errno)
	}

	return buf[:size], nil
}

// savedSYNMax holds the largest IPv6 + TCP header pair (40 + 60 bytes) with room to spare.
const savedSYNMax = 512

const usPerMs = 1000.0

func tcpStats(c *net.TCPConn) (*TCPStats, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("syscall conn: %w", err)
	}

	var (
		info *unix.TCPInfo
		ierr error
	)

	err = rc.Control(func(fd uintptr) {
		info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}

	if ierr != nil {
		return nil, fmt.Errorf("TCP_INFO: %w", ierr)
	}

	return &TCPStats{
		RTTMillis:    float64(info.Rtt) / usPerMs,
		RTTVarMillis: float64(info.Rttvar) / usPerMs,
		MinRTTMillis: float64(info.Min_rtt) / usPerMs,
		SndMSS:       info.Snd_mss,
		RcvMSS:       info.Rcv_mss,
		PMTU:         info.Pmtu,
	}, nil
}
