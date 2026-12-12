package simnet

import (
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestCodel(t *testing.T) {
	for _, ecn := range []protocol.ECN{protocol.ECT0, protocol.ECNNon} {
		t.Run(ecn.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				marked, dropped := sendAtTwiceTheLinkRate(t, LinkSettings{}, ecn)
				// The sojourn time exceeds 5ms at packet 10, which leaves at 10ms.
				// The first signal is one interval later, the next ones follow the control law.
				// Dropped packets don't use the link, so later packets leave earlier.
				if ecn == protocol.ECT0 {
					require.Equal(t, []int{110, 210, 281}, marked)
					require.Empty(t, dropped)
				} else {
					require.Empty(t, marked)
					require.Equal(t, []int{110, 211, 283}, dropped)
				}
			})
		})
	}
}

// sendAtTwiceTheLinkRate sends 300 packets over a link that sends one packet per millisecond,
// overriding the MTU and bandwidth in settings.
// It returns the indices of the packets that were marked and dropped.
func sendAtTwiceTheLinkRate(t *testing.T, settings LinkSettings, ecn protocol.ECN) (marked, dropped []int) {
	const numPackets = 300

	var received []Packet
	router := &testRouter{onSend: func(p Packet) { received = append(received, p) }}
	settings.MTU = 1250
	settings.Bandwidth = 10_000_000
	link := SimulatedLink{
		UplinkSettings: settings,
		UploadPacket:   router,
		downloadPacket: router,
	}
	link.Start()
	// don't send at the same time as DualPI2's updates, which run every 15 ms
	time.Sleep(time.Millisecond / 4)
	for i := range numPackets {
		data := make([]byte, 1250)
		binary.BigEndian.PutUint16(data, uint16(i))
		require.NoError(t, link.SendPacket(Packet{Data: data, ECN: ecn}))
		time.Sleep(time.Millisecond / 2)
	}
	time.Sleep(time.Second)
	require.NoError(t, link.Close())

	var next int
	for _, p := range received {
		i := int(binary.BigEndian.Uint16(p.Data))
		for ; next < i; next++ {
			dropped = append(dropped, next)
		}
		next = i + 1
		if p.ECN == protocol.ECNCE {
			marked = append(marked, i)
		}
	}
	for ; next < numPackets; next++ {
		dropped = append(dropped, next)
	}
	return marked, dropped
}
