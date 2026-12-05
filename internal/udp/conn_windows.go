//go:build windows

package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// conn reads like a basicConn, and writes batches of packets in a single call
// using UDP segmentation offload (USO) if the stack supports it.
type conn struct {
	basicConn
	udpConn OOBCapablePacketConn
	gso     bool
}

var _ Conn = &conn{}

func newConn(c OOBCapablePacketConn, supportsDF bool) (*conn, error) {
	var gso bool
	if rawConn, err := c.SyscallConn(); err == nil {
		gso = isGSOEnabled(rawConn)
	}
	return &conn{
		basicConn: basicConn{PacketConn: c, supportsDF: supportsDF},
		udpConn:   c,
		gso:       gso,
	}, nil
}

func (c *conn) WritePacket(b []byte, addr net.Addr, packetInfoOOB []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	if gsoSize == 0 {
		return c.basicConn.WritePacket(b, addr, packetInfoOOB, 0, ecn)
	}
	if !c.gso {
		panic("GSO disabled")
	}
	if ecn != protocol.ECNUnsupported {
		panic("cannot use ECN on Windows")
	}
	n, _, err := c.udpConn.WriteMsgUDP(b, appendUDPSegmentSizeMsg(packetInfoOOB, gsoSize), addr.(*net.UDPAddr))
	return n, err
}

func (c *conn) Capabilities() Capabilities {
	return Capabilities{DF: c.supportsDF, GSO: c.gso}
}

// isGSOEnabled tests if the stack supports UDP segmentation offload (USO).
func isGSOEnabled(conn syscall.RawConn) bool {
	disabled, err := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GSO"))
	if err == nil && disabled {
		return false
	}
	var serr error
	if err := conn.Control(func(fd uintptr) {
		_, serr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
	}); err != nil {
		return false
	}
	return serr == nil
}

// appendUDPSegmentSizeMsg appends a UDP_SEND_MSG_SIZE control message, laid out
// as WSA_CMSG_SPACE and WSA_CMSG_LEN in ws2def.h describe it.
func appendUDPSegmentSizeMsg(b []byte, size uint16) []byte {
	const (
		align   = unsafe.Alignof(windows.WSACMSGHDR{})
		hdrLen  = (unsafe.Sizeof(windows.WSACMSGHDR{}) + align - 1) &^ (align - 1)
		dataLen = 4 // payload is a DWORD
		space   = hdrLen + (dataLen+align-1)&^(align-1)
	)
	startLen := len(b)
	b = append(b, make([]byte, space)...)
	h := (*windows.WSACMSGHDR)(unsafe.Pointer(&b[startLen]))
	h.Len = hdrLen + dataLen
	h.Level = windows.IPPROTO_UDP
	h.Type = windows.UDP_SEND_MSG_SIZE
	binary.NativeEndian.PutUint32(b[startLen+int(hdrLen):], uint32(size))
	return b
}

func inspectReadBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

func inspectWriteBuffer(c syscall.RawConn) (int, error) {
	var size int
	var serr error
	if err := c.Control(func(fd uintptr) {
		size, serr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}); err != nil {
		return 0, err
	}
	return size, serr
}

const (
	// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/constant.IP_DONTFRAGMENT.html
	//nolint:stylecheck
	IP_DONTFRAGMENT = 14
	// https://microsoft.github.io/windows-docs-rs/doc/windows/Win32/Networking/WinSock/constant.IPV6_DONTFRAG.html
	//nolint:stylecheck
	IPV6_DONTFRAG = 14
)

func setDF(rawConn syscall.RawConn) (bool, error) {
	var errDFIPv4, errDFIPv6 error
	if err := rawConn.Control(func(fd uintptr) {
		errDFIPv4 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_DONTFRAGMENT, 1)
		errDFIPv6 = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, IPV6_DONTFRAG, 1)
	}); err != nil {
		return false, err
	}
	switch {
	case errDFIPv4 == nil && errDFIPv6 == nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv4 and IPv6.")
	case errDFIPv4 == nil && errDFIPv6 != nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv4.")
	case errDFIPv4 != nil && errDFIPv6 == nil:
		utils.DefaultLogger.Debugf("Setting DF for IPv6.")
	case errDFIPv4 != nil && errDFIPv6 != nil:
		return false, errors.New("setting DF failed for both IPv4 and IPv6")
	}
	return true, nil
}

func IsSendMsgSizeErr(err error) bool {
	// https://docs.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
	return errors.Is(err, windows.WSAEMSGSIZE)
}

func IsRecvMsgSizeErr(err error) bool {
	// https://docs.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
	return errors.Is(err, windows.WSAEMSGSIZE)
}

const desiredBufferSize = 7 << 20 // 7 MiB
