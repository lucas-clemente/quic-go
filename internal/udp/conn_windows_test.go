//go:build windows

package udp

import (
	"net"
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestConnGSO(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		ip      net.IP
	}{
		{name: "IPv4", network: "udp4", ip: net.IPv4(127, 0, 0, 1)},
		{name: "IPv6", network: "udp6", ip: net.IPv6loopback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := listenUDP(t, tc.network, tc.ip)
			client := listenUDP(t, tc.network, tc.ip)
			require.True(t, client.Capabilities().GSO)

			// the stack splits the packet into segments of gsoSize bytes, the last one may be shorter
			_, err := client.WritePacket([]byte("foobarbazqu"), server.LocalAddr(), nil, 3, protocol.ECNUnsupported)
			require.NoError(t, err)
			for _, s := range []string{"foo", "bar", "baz", "qu"} {
				p, err := server.ReadPacket()
				require.NoError(t, err)
				require.Equal(t, s, string(p.Data))
				require.Equal(t, client.LocalAddr(), p.RemoteAddr)
				p.Buffer.Release()
			}
		})
	}
}

func TestConnGSODisabled(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	client := listenUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	require.False(t, client.Capabilities().GSO)
}
