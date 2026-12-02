package wire

import (
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestGetAndPutStreamFrames(t *testing.T) {
	f := GetStreamFrame()
	putStreamFrame(f)
}

func TestPanicOnPuttingStreamFrameWithWrongCapacity(t *testing.T) {
	f := GetStreamFrame()
	f.Data = []byte("foobar")
	require.PanicsWithValue(t, "wire.PutStreamFrame called with packet of wrong size!", func() { putStreamFrame(f) })
}

func TestAcceptStreamFramesNotFromBuffer(t *testing.T) {
	f := &StreamFrame{Data: []byte("foobar")}
	putStreamFrame(f)
	// No assertion needed as we're just checking it doesn't panic
}

func TestGetStreamFramesWithCapacity(t *testing.T) {
	for _, tc := range []struct {
		n, cap int
	}{
		{n: 1, cap: protocol.MaxPacketBufferSize},
		{n: protocol.MaxPacketBufferSize, cap: protocol.MaxPacketBufferSize},
		{n: protocol.MaxPacketBufferSize + 1, cap: 2048},
		{n: 2048, cap: 2048},
		{n: 2049, cap: 4096},
		{n: 8952, cap: 16384},
		{n: protocol.MaxUDPPayloadSize, cap: 65536},
	} {
		f := GetStreamFrameWithCapacity(protocol.ByteCount(tc.n))
		require.Equal(t, tc.cap, cap(f.Data), "n: %d", tc.n)
		putStreamFrame(f)
	}
	require.Panics(t, func() { GetStreamFrameWithCapacity(1<<16 + 1) })
}

func TestPanicOnPuttingLargeStreamFrameWithWrongCapacity(t *testing.T) {
	f := GetStreamFrameWithCapacity(5000)
	f.Data = make([]byte, 0, 5000)
	require.PanicsWithValue(t, "wire.PutStreamFrame called with packet of wrong size!", func() { putStreamFrame(f) })
	f.Data = make([]byte, 0, 1<<17)
	require.PanicsWithValue(t, "wire.PutStreamFrame called with packet of wrong size!", func() { putStreamFrame(f) })
}
