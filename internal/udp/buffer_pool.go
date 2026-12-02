package udp

import (
	"sync"

	"github.com/quic-go/quic-go/internal/protocol"
)

type PacketBuffer struct {
	Data []byte

	// refCount counts how many packets Data is used in.
	// It doesn't support concurrent use.
	// It is > 1 when used for coalesced packet.
	refCount int
}

// Split increases the refCount.
// It must be called when a packet buffer is used for more than one packet,
// e.g. when splitting coalesced packets.
func (b *PacketBuffer) Split() {
	b.refCount++
}

// Decrement decrements the reference counter.
// It doesn't put the buffer back into the pool.
func (b *PacketBuffer) Decrement() {
	b.refCount--
	if b.refCount < 0 {
		panic("negative packetBuffer refCount")
	}
}

// MaybeRelease puts the packet buffer back into the pool,
// if the reference counter already reached 0.
func (b *PacketBuffer) MaybeRelease() {
	// only put the packetBuffer back if it's not used any more
	if b.refCount == 0 {
		b.putBack()
	}
}

// Release puts back the packet buffer into the pool.
// It should be called when processing is definitely finished.
func (b *PacketBuffer) Release() {
	b.Decrement()
	if b.refCount != 0 {
		panic("packetBuffer refCount not zero")
	}
	b.putBack()
}

// Len returns the length of Data
func (b *PacketBuffer) Len() protocol.ByteCount { return protocol.ByteCount(len(b.Data)) }
func (b *PacketBuffer) Cap() protocol.ByteCount { return protocol.ByteCount(cap(b.Data)) }

func (b *PacketBuffer) putBack() {
	pool, ok := existingPool(protocol.ByteCount(cap(b.Data)))
	if !ok {
		panic("putPacketBuffer called with packet of wrong size!")
	}
	pool.Put(b)
}

var bufferPool, largeBufferPool sync.Pool

// otherPools holds the pools for buffer sizes other than the default ones,
// used by Transports configured with a larger maximum packet size.
var otherPools sync.Map // protocol.ByteCount -> *sync.Pool

func existingPool(size protocol.ByteCount) (*sync.Pool, bool) {
	if size == protocol.MaxPacketBufferSize {
		return &bufferPool, true
	}
	if size == protocol.MaxLargePacketBufferSize {
		return &largeBufferPool, true
	}
	p, ok := otherPools.Load(size)
	if !ok {
		return nil, false
	}
	return p.(*sync.Pool), true
}

func getPool(size protocol.ByteCount) *sync.Pool {
	if p, ok := existingPool(size); ok {
		return p
	}
	p, _ := otherPools.LoadOrStore(size, &sync.Pool{
		New: func() any { return &PacketBuffer{Data: make([]byte, 0, size)} },
	})
	return p.(*sync.Pool)
}

func getBuffer(pool *sync.Pool) *PacketBuffer {
	buf := pool.Get().(*PacketBuffer)
	buf.refCount = 1
	buf.Data = buf.Data[:0]
	return buf
}

// GetPacketBuffer returns a buffer of protocol.MaxPacketBufferSize bytes.
func GetPacketBuffer() *PacketBuffer { return getBuffer(&bufferPool) }

// GetLargePacketBuffer returns a buffer of protocol.MaxLargePacketBufferSize bytes.
func GetLargePacketBuffer() *PacketBuffer { return getBuffer(&largeBufferPool) }

// GetPacketBufferWithSize returns a buffer with a capacity of size bytes.
func GetPacketBufferWithSize(size protocol.ByteCount) *PacketBuffer {
	return getBuffer(getPool(size))
}

// shrink copies a received packet of up to protocol.MaxPacketBufferSize bytes
// out of a larger buffer, so that queued packets don't hold on to large buffers.
func shrink(buffer *PacketBuffer, n int) *PacketBuffer {
	if buffer.Cap() <= protocol.MaxPacketBufferSize || n > protocol.MaxPacketBufferSize {
		buffer.Data = buffer.Data[:n]
		return buffer
	}
	small := GetPacketBuffer()
	small.Data = append(small.Data, buffer.Data[:n]...)
	buffer.Release()
	return small
}

func init() {
	bufferPool.New = func() any {
		return &PacketBuffer{Data: make([]byte, 0, protocol.MaxPacketBufferSize)}
	}
	largeBufferPool.New = func() any {
		return &PacketBuffer{Data: make([]byte, 0, protocol.MaxLargePacketBufferSize)}
	}
}
