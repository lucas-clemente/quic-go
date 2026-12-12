package simnet

import (
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// DualPI2 parameters, from RFC 9332, Figure 2
const (
	// DualQ Coupled framework parameters
	dualPI2K = 2 // coupling factor
	// The WRR scheduler gives the Classic queue a weight of 1/16:
	// while both queues have packets, it sends this many L4S packets per Classic packet.
	dualPI2L4SPacketsPerClassic = 15

	// PI2 Classic AQM parameters
	dualPI2Target = 15 * time.Millisecond
	dualPI2RTTMax = 100 * time.Millisecond
	// PI2 constants derived from the PI2 parameters
	dualPI2PCMax   = 1.0 / (dualPI2K * dualPI2K)
	dualPI2Tupdate = min(dualPI2Target, dualPI2RTTMax/3)
	dualPI2Alpha   = 0.1 * float64(dualPI2Tupdate) * float64(time.Second) / (float64(dualPI2RTTMax) * float64(dualPI2RTTMax))
	dualPI2Beta    = 0.3 * float64(time.Second) / float64(dualPI2RTTMax)

	// L4S ramp AQM parameters
	dualPI2MinTh = 800 * time.Microsecond
	dualPI2Range = 400 * time.Microsecond
	dualPI2MaxTh = dualPI2MinTh + dualPI2Range
	dualPI2ThLen = 1 // packets
	// L4S constants
	dualPI2PLMax = 1
)

// dualPI2 is the DualQ Coupled PI2 AQM (RFC 9332, Appendix A).
// ECT(1) and CE packets use the L4S queue, all others the Classic queue.
type dualPI2 struct {
	mtu   int
	limit int // bytes

	mu        sync.Mutex
	lq        dualPI2Queue
	cq        dualPI2Queue
	closed    bool
	newPacket chan struct{}

	// L4S packets the WRR scheduler sends before the next Classic packet
	l4sCredit int

	// PI2 state, named as in RFC 9332
	pPrime float64 // p'
	pCL    float64
	pC     float64
	prevq  time.Duration
}

var _ aqm = &dualPI2{}

func newDualPI2(mtu, bandwidth int) *dualPI2 {
	maxLinkRate := float64(bandwidth / 8) // bytes per second
	q := &dualPI2{
		mtu:       mtu,
		limit:     int(maxLinkRate * (250 * time.Millisecond).Seconds()),
		newPacket: make(chan struct{}, 1),
		l4sCredit: dualPI2L4SPacketsPerClassic,
	}
	time.AfterFunc(dualPI2Tupdate, q.update)
	return q
}

// Enqueue is RFC 9332's dualpi2_enqueue().
func (q *dualPI2) Enqueue(pkt Packet) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return
	}
	// drop the packet if the buffer is full
	if q.lq.Bytes()+q.cq.Bytes()+q.mtu > q.limit {
		return
	}
	timestamp := time.Now()
	if pkt.ECN == protocol.ECT1 || pkt.ECN == protocol.ECNCE {
		q.lq.Enqueue(pkt, timestamp)
	} else {
		q.cq.Enqueue(pkt, timestamp)
	}

	select {
	case q.newPacket <- struct{}{}:
	default:
	}
}

// Dequeue blocks until a packet can be sent.
// It returns net.ErrClosed once the queue is closed.
func (q *dualPI2) Dequeue() (Packet, error) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return Packet{}, net.ErrClosed
		}
		pkt := q.dequeue(time.Now())
		q.mu.Unlock()
		if pkt != nil {
			return *pkt, nil
		}
		<-q.newPacket
	}
}

// Close unblocks Dequeue and stops the PI2 updates.
func (q *dualPI2) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.closed = true
	close(q.newPacket)
}

// dequeue is RFC 9332's dualpi2_dequeue(), including the edge cases (Figure 7).
// It returns nil if both queues are empty.
func (q *dualPI2) dequeue(now time.Time) *Packet {
	for q.lq.Bytes()+q.cq.Bytes() > 0 {
		// Deviation from the pseudocode: like the Linux implementation (RFC 9332, Appendix A.1),
		// don't apply Classic and coupled marking or dropping if less than 2 MTU are queued.
		applyBaseAQM := q.lq.Bytes()+q.cq.Bytes() >= 2*q.mtu
		if q.scheduler() == &q.lq {
			pkt := q.lq.Dequeue()
			if q.pCL < dualPI2PLMax {
				var pLPrime float64
				if q.lq.Len() > dualPI2ThLen {
					pLPrime = laqm(q.lq.Time(now))
				}
				pL := pLPrime
				if applyBaseAQM {
					pL = max(pLPrime, q.pCL)
				}
				if q.lq.Recur(pL) {
					pkt.ECN = protocol.ECNCE
				}
			} else if applyBaseAQM {
				// overload saturation: revert to Classic drop
				if q.lq.Recur(q.pC) {
					continue
				}
				if q.lq.Recur(q.pCL) {
					pkt.ECN = protocol.ECNCE
				}
			}
			return &pkt.Packet
		}

		pkt := q.cq.Dequeue()
		if applyBaseAQM && q.cq.Recur(q.pC) {
			// drop Not-ECT packets, and all packets on overload
			if !isECNCapable(pkt.ECN) || q.pC >= dualPI2PCMax {
				continue
			}
			pkt.ECN = protocol.ECNCE
		}
		return &pkt.Packet
	}
	return nil
}

// scheduler is a WRR scheduler.
// The credit only changes if both queues have packets.
func (q *dualPI2) scheduler() *dualPI2Queue {
	if q.cq.Len() == 0 {
		return &q.lq
	}
	if q.lq.Len() == 0 {
		return &q.cq
	}
	if q.l4sCredit > 0 {
		q.l4sCredit--
		return &q.lq
	}
	q.l4sCredit = dualPI2L4SPacketsPerClassic
	return &q.cq
}

// update is RFC 9332's dualpi2_update(), including the overload code (Figure 8).
// It runs every Tupdate.
func (q *dualPI2) update() {
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.closed {
		return
	}
	time.AfterFunc(dualPI2Tupdate, q.update)

	now := time.Now()
	curq := max(q.cq.Time(now), q.lq.Time(now))
	q.pPrime += dualPI2Alpha*(curq-dualPI2Target).Seconds() + dualPI2Beta*(curq-q.prevq).Seconds()
	q.pPrime = min(max(q.pPrime, 0), 1)
	q.pCL = q.pPrime * dualPI2K
	q.pC = q.pPrime * q.pPrime
	q.prevq = curq
}

// laqm is RFC 9332's Native L4S AQM, a ramp from minTh to maxTh.
func laqm(qdelay time.Duration) float64 {
	if qdelay >= dualPI2MaxTh {
		return 1
	}
	if qdelay > dualPI2MinTh {
		return float64(qdelay-dualPI2MinTh) / float64(dualPI2Range)
	}
	return 0
}

type dualPI2Packet struct {
	Packet
	timestamp time.Time
}

// dualPI2Queue is one of DualPI2's two FIFO queues.
type dualPI2Queue struct {
	packets []dualPI2Packet
	bytes   int
	count   float64 // for Recur
}

func (q *dualPI2Queue) Enqueue(pkt Packet, timestamp time.Time) {
	q.packets = append(q.packets, dualPI2Packet{Packet: pkt, timestamp: timestamp})
	q.bytes += len(pkt.Data)
}

// Dequeue removes the head packet. The queue must not be empty.
func (q *dualPI2Queue) Dequeue() dualPI2Packet {
	pkt := q.packets[0]
	q.packets = q.packets[1:]
	q.bytes -= len(pkt.Data)
	return pkt
}

// Bytes returns the queue length in bytes.
func (q *dualPI2Queue) Bytes() int { return q.bytes }

// Len returns the queue length in packets.
func (q *dualPI2Queue) Len() int { return len(q.packets) }

// Time returns how long the head packet has been queued, or 0 if the queue is empty.
func (q *dualPI2Queue) Time(now time.Time) time.Duration {
	if len(q.packets) == 0 {
		return 0
	}
	return now.Sub(q.packets[0].timestamp)
}

// Recur is RFC 9332's recur(). It returns true with the given likelihood, without randomness.
func (q *dualPI2Queue) Recur(likelihood float64) bool {
	q.count += likelihood
	if q.count > 1 {
		q.count--
		return true
	}
	return false
}
