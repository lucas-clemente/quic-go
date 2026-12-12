package simnet

import (
	"testing"
	"testing/synctest"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestDualPI2(t *testing.T) {
	for _, ecn := range []protocol.ECN{protocol.ECT1, protocol.ECT0, protocol.ECNNon} {
		t.Run(ecn.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				marked, dropped := sendAtTwiceTheLinkRate(t, LinkSettings{DualPI2: true}, ecn)
				// Once p' reaches 1/2, the queue is overloaded,
				// and both queues drop packets with probability p'^2.
				switch ecn {
				case protocol.ECT1:
					// When packet i leaves, lq.time() is the age of the next packet, (i-1)/2 ms.
					// The L4S ramp starts at 0.8 ms.
					require.Equal(t, 4, marked[0])
					require.Equal(t, 256, dropped[0])
				case protocol.ECT0:
					// The Classic queue marks with probability p'^2.
					require.Equal(t, 113, marked[0])
					require.Equal(t, 257, dropped[0])
				case protocol.ECNNon:
					require.Empty(t, marked)
					require.Equal(t, 113, dropped[0])
				}
			})
		})
	}
}
