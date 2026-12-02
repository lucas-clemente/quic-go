package wire

import (
	"math/bits"
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

var pool sync.Pool

// largePools hold STREAM frames for packets larger than protocol.MaxPacketBufferSize.
// Their buffers are powers of two, from 2 KiB to 64 KiB.
var largePools [largePoolMaxExp - largePoolMinExp + 1]sync.Pool

const (
	largePoolMinExp = 11
	largePoolMaxExp = 16
)

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.MaxPacketBufferSize),
			fromPool: true,
		}
	}
	for i := range largePools {
		size := 1 << (largePoolMinExp + i)
		largePools[i].New = func() any {
			return &StreamFrame{
				Data:     make([]byte, 0, size),
				fromPool: true,
			}
		}
	}
}

func GetStreamFrame() *StreamFrame {
	f := pool.Get().(*StreamFrame)
	return f
}

// GetStreamFrameWithCapacity returns a STREAM frame that can hold at least n bytes of data.
func GetStreamFrameWithCapacity(n protocol.ByteCount) *StreamFrame {
	if n <= protocol.MaxPacketBufferSize {
		return GetStreamFrame()
	}
	if n > 1<<largePoolMaxExp {
		panic("wire.GetStreamFrameWithCapacity called with a size that is too large")
	}
	exp := max(largePoolMinExp, bits.Len64(uint64(n-1)))
	return largePools[exp-largePoolMinExp].Get().(*StreamFrame)
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	c := cap(f.Data)
	if c == protocol.MaxPacketBufferSize {
		pool.Put(f)
		return
	}
	exp := bits.Len(uint(c)) - 1
	if c != 1<<exp || exp < largePoolMinExp || exp > largePoolMaxExp {
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
	largePools[exp-largePoolMinExp].Put(f)
}
