//go:build !linux

package capture

import (
	"net"
	"syscall"
)

func listenControl(_, _ string, _ syscall.RawConn) error { return nil }

func savedSYN(_ *net.TCPConn) ([]byte, error) { return nil, ErrUnsupported }

func tcpStats(_ *net.TCPConn) (*TCPStats, error) { return nil, ErrUnsupported }
