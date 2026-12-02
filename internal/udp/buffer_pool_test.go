package udp

import (
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestBufferPoolSizes(t *testing.T) {
	buf1 := GetPacketBuffer()
	require.Equal(t, protocol.MaxPacketBufferSize, cap(buf1.Data))
	require.Zero(t, buf1.Len())
	buf1.Data = append(buf1.Data, []byte("foobar")...)
	require.Equal(t, protocol.ByteCount(6), buf1.Len())

	buf2 := GetPacketBufferWithSize(protocol.MaxLargePacketBufferSize)
	require.Equal(t, protocol.MaxLargePacketBufferSize, cap(buf2.Data))
	require.Zero(t, buf2.Len())
}

func TestBufferPoolRelease(t *testing.T) {
	buf1 := GetPacketBuffer()
	buf1.Release()
	// panics if released twice
	require.PanicsWithValue(t, "negative packetBuffer refCount", func() { buf1.Release() })

	// panics if wrong-sized buffers are passed
	buf2 := GetPacketBufferWithSize(protocol.MaxLargePacketBufferSize)
	buf2.Data = make([]byte, 10) // replace the underlying slice
	require.PanicsWithValue(t, "putPacketBuffer called with packet of wrong size!", func() { buf2.Release() })
}

func TestBufferPoolSplitting(t *testing.T) {
	buf := GetPacketBuffer()
	buf.Split()
	buf.Split()
	// now we have 3 parts
	buf.Decrement()
	buf.Decrement()
	buf.Decrement()
	require.PanicsWithValue(t, "negative packetBuffer refCount", func() { buf.Decrement() })
}

func TestBufferPoolOtherSizes(t *testing.T) {
	buf := GetPacketBufferWithSize(9000)
	require.Equal(t, 9000, cap(buf.Data))
	require.Zero(t, buf.Len())
	buf.Data = append(buf.Data, []byte("foobar")...)
	buf.Release()

	buf = GetPacketBufferWithSize(9000)
	require.Zero(t, buf.Len())
	buf.Release()

	// the default sizes use the default pools
	buf = GetPacketBufferWithSize(protocol.MaxPacketBufferSize)
	require.Equal(t, protocol.MaxPacketBufferSize, cap(buf.Data))
	buf.Release()
	buf = GetPacketBufferWithSize(protocol.MaxLargePacketBufferSize)
	require.Equal(t, protocol.MaxLargePacketBufferSize, cap(buf.Data))
	buf.Release()

	// buffers of a size that no pool was created for can't be released
	buf = GetPacketBufferWithSize(9000)
	buf.Data = make([]byte, 0, 12345)
	require.PanicsWithValue(t, "putPacketBuffer called with packet of wrong size!", func() { buf.Release() })
}
