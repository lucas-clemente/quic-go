package self_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/testutils/events"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

func TestInitialPacketSize(t *testing.T) {
	server := newUDPConnLocalhost(t)
	client := newUDPConnLocalhost(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		quic.Dial(ctx, client, server.LocalAddr(), getTLSClientConfig(), getQuicConfig(&quic.Config{
			InitialPacketSize: 1337,
		}))
	}()

	buf := make([]byte, 2000)
	n, _, err := server.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, 1337, n)

	cancel()
	<-done
}

func TestPathMTUDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 5 * time.Millisecond
		const mtu = 1400

		var mx sync.Mutex
		var maxPacketSizeServer int
		var clientPacketSizes []int
		clientAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
		serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		n := &simnet.Simnet{
			Router: &callbackRouter{
				Router: &simnet.PerfectRouter{},
				OnSendPacket: func(p simnet.Packet) {
					mx.Lock()
					defer mx.Unlock()
					if p.To.String() == serverAddr.String() {
						clientPacketSizes = append(clientPacketSizes, len(p.Data))
					} else {
						maxPacketSizeServer = max(maxPacketSizeServer, len(p.Data))
					}
				},
			},
		}
		// the link drops packets larger than the MTU before they reach the router
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2, Uplink: simnet.LinkSettings{MTU: mtu}}
		clientPacketConn := n.NewEndpoint(clientAddr, settings)
		defer clientPacketConn.Close()
		serverPacketConn := n.NewEndpoint(serverAddr, settings)
		defer serverPacketConn.Close()
		defer n.Close()

		ln, err := quic.Listen(
			serverPacketConn,
			getTLSConfig(),
			getQuicConfig(&quic.Config{
				InitialPacketSize:       1234,
				DisablePathMTUDiscovery: true,
				EnableDatagrams:         true,
			}),
		)
		require.NoError(t, err)
		defer ln.Close()

		var eventRecorder events.Recorder
		conn, err := quic.Dial(
			context.Background(),
			clientPacketConn,
			serverAddr,
			getTLSClientConfig(),
			getQuicConfig(&quic.Config{
				InitialPacketSize: protocol.MinInitialPacketSize,
				EnableDatagrams:   true,
				Tracer:            newTracer(&eventRecorder),
			}),
		)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")

		serverConn, err := ln.Accept(context.Background())
		require.NoError(t, err)
		defer serverConn.CloseWithError(0, "")

		serverErrChan := make(chan error, 1)
		go func() {
			str, err := serverConn.AcceptStream(context.Background())
			if err != nil {
				serverErrChan <- err
				return
			}
			defer str.Close()
			if _, err := io.Copy(str, str); err != nil {
				serverErrChan <- err
				return
			}
		}()

		err = conn.SendDatagram(make([]byte, 2000))
		var datagramErr *quic.DatagramTooLargeError
		require.ErrorAs(t, err, &datagramErr)
		initialMaxDatagramSize := datagramErr.MaxDatagramPayloadSize

		str, err := conn.OpenStream()
		require.NoError(t, err)

		clientErrChan := make(chan error, 1)
		go func() {
			data, err := io.ReadAll(str)
			if err != nil {
				clientErrChan <- err
				return
			}
			if !bytes.Equal(data, PRDataLong) {
				clientErrChan <- fmt.Errorf("echoed data doesn't match: %x", data)
				return
			}
			clientErrChan <- nil
		}()

		_, err = str.Write(PRDataLong)
		require.NoError(t, err)
		str.Close()

		select {
		case err := <-clientErrChan:
			require.NoError(t, err)
		case err := <-serverErrChan:
			t.Fatalf("server error: %v", err)
		case <-time.After(20 * time.Second):
			t.Fatal("timeout")
		}

		err = conn.SendDatagram(make([]byte, 2000))
		require.Error(t, err)
		require.ErrorAs(t, err, &datagramErr)
		finalMaxDatagramSize := datagramErr.MaxDatagramPayloadSize

		mx.Lock()
		defer mx.Unlock()
		require.NotEmpty(t, eventRecorder.Events(qlog.MTUUpdated{}))

		var mtus []int
		for _, ev := range eventRecorder.Events(qlog.MTUUpdated{}) {
			mtus = append(mtus, ev.(qlog.MTUUpdated).Value)
		}

		var numProbes int
		for _, ev := range eventRecorder.Events(qlog.PacketSent{}) {
			if ev.(qlog.PacketSent).IsMTUProbePacket {
				numProbes++
			}
		}
		require.NotZero(t, numProbes)

		maxPacketSizeClient := mtus[len(mtus)-1]
		t.Logf("max client packet size: %d, MTU: %d", maxPacketSizeClient, mtu)
		t.Logf("max datagram size: initial: %d, final: %d", initialMaxDatagramSize, finalMaxDatagramSize)
		t.Logf("max server packet size: %d, MTU: %d", maxPacketSizeServer, mtu)

		require.GreaterOrEqual(t, maxPacketSizeClient, mtu-25)
		const maxDiff = 40 // this includes the 21 bytes for the short header, 16 bytes for the encryption tag, and framing overhead
		require.GreaterOrEqual(t, int(initialMaxDatagramSize), protocol.MinInitialPacketSize-maxDiff)
		require.GreaterOrEqual(t, int(finalMaxDatagramSize), maxPacketSizeClient-maxDiff)
		// MTU discovery was disabled on the server side
		require.Equal(t, 1234, maxPacketSizeServer)

		var numPacketsLargerThanDiscoveredMTU int
		for _, s := range clientPacketSizes {
			if s > maxPacketSizeClient {
				numPacketsLargerThanDiscoveredMTU++
			}
		}
		// The client shouldn't have sent any packets larger than the MTU it discovered,
		// except for at most one MTU probe packet.
		require.LessOrEqual(t, numPacketsLargerThanDiscoveredMTU, 1)
	})
}

func TestPathMTUDiscoveryJumboPackets(t *testing.T) {
	t.Run("both endpoints", func(t *testing.T) {
		skipIfLoopbackMTUBelow(t, 9000)
		testPathMTUDiscoveryJumboPackets(t, 9000, 9000, 9000)
	})
	t.Run("larger than 16 KiB", func(t *testing.T) {
		// the length of STREAM frames takes 4 bytes to encode
		skipIfLoopbackMTUBelow(t, 30000)
		testPathMTUDiscoveryJumboPackets(t, 30000, 30000, 30000)
	})
	t.Run("server with the default", func(t *testing.T) {
		// the client's MTU is limited by the server's max_udp_payload_size
		testPathMTUDiscoveryJumboPackets(t, 9000, 0, protocol.MaxPacketBufferSize)
	})
	t.Run("client with the default", func(t *testing.T) {
		testPathMTUDiscoveryJumboPackets(t, 0, 9000, protocol.MaxPacketBufferSize)
	})
}

// skipIfLoopbackMTUBelow skips the test if the loopback interface
// doesn't support UDP packets of the given size.
func skipIfLoopbackMTUBelow(t *testing.T, size int) {
	if runtime.GOOS == "windows" {
		t.Skip("not tested on Windows")
	}
	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.MTU >= size+28 { // IPv4 and UDP headers
			return
		}
	}
	t.Skipf("loopback interface doesn't support %d byte packets", size)
}

func testPathMTUDiscoveryJumboPackets(t *testing.T, clientMax, serverMax uint16, expectedMTU int) {
	serverTr := &quic.Transport{Conn: newUDPConnLocalhost(t), MaxUDPPayloadSize: serverMax}
	defer serverTr.Close()
	ln, err := serverTr.Listen(getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	var eventRecorder events.Recorder
	clientTr := &quic.Transport{Conn: newUDPConnLocalhost(t), MaxUDPPayloadSize: clientMax}
	defer clientTr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := clientTr.Dial(ctx, ln.Addr(), getTLSClientConfig(), getQuicConfig(&quic.Config{Tracer: newTracer(&eventRecorder)}))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	serverConn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer serverConn.CloseWithError(0, "")

	serverErrChan := make(chan error, 1)
	go func() {
		str, err := serverConn.AcceptStream(context.Background())
		if err != nil {
			serverErrChan <- err
			return
		}
		data, err := io.ReadAll(str)
		if err != nil {
			serverErrChan <- err
			return
		}
		if !bytes.Equal(data, PRDataLong) {
			serverErrChan <- fmt.Errorf("received data doesn't match")
			return
		}
		serverErrChan <- str.Close()
	}()

	str, err := conn.OpenStream()
	require.NoError(t, err)
	_, err = str.Write(PRDataLong)
	require.NoError(t, err)
	require.NoError(t, str.Close())
	select {
	case err := <-serverErrChan:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}

	// the transport parameters sent by the client, and received from the server
	for _, ev := range eventRecorder.Events(qlog.ParametersSet{}) {
		params := ev.(qlog.ParametersSet)
		if params.Initiator == qlog.InitiatorLocal {
			require.Equal(t, protocol.ByteCount(max(clientMax, protocol.MaxPacketBufferSize)), params.MaxUDPPayloadSize)
		} else {
			require.Equal(t, protocol.ByteCount(max(serverMax, protocol.MaxPacketBufferSize)), params.MaxUDPPayloadSize)
		}
	}

	var mtu int
	for _, ev := range eventRecorder.Events(qlog.MTUUpdated{}) {
		mtu = max(mtu, ev.(qlog.MTUUpdated).Value)
	}
	var maxPacketSize int
	for _, ev := range eventRecorder.Events(qlog.PacketSent{}) {
		maxPacketSize = max(maxPacketSize, ev.(qlog.PacketSent).Raw.Length)
	}
	t.Logf("MTU: %d, largest packet sent: %d", mtu, maxPacketSize)
	require.LessOrEqual(t, mtu, expectedMTU)
	require.GreaterOrEqual(t, mtu, expectedMTU-25)
	require.LessOrEqual(t, maxPacketSize, expectedMTU)
}

func TestAddPathMaxUDPPayloadSize(t *testing.T) {
	ln, err := quic.Listen(newUDPConnLocalhost(t), getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	tr := &quic.Transport{Conn: newUDPConnLocalhost(t), MaxUDPPayloadSize: 9000}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")

	// the new path would truncate packets that the peer is allowed to send
	tr2 := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer tr2.Close()
	_, err = conn.AddPath(tr2)
	require.ErrorContains(t, err, "smaller than the connection's")

	tr3 := &quic.Transport{Conn: newUDPConnLocalhost(t), MaxUDPPayloadSize: 9000}
	defer tr3.Close()
	_, err = conn.AddPath(tr3)
	require.NoError(t, err)
}

func TestPathMTUDiscoveryJumboPacketsBottleneck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 5 * time.Millisecond
		// the client's link to the server supports jumbo packets, but not 9000 bytes
		const mtu = 4000

		clientAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
		serverAddr := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		n := &simnet.Simnet{Router: &simnet.PerfectRouter{}}
		clientPacketConn := n.NewEndpoint(clientAddr, simnet.NodeBiDiLinkSettings{
			Latency:  rtt / 2,
			Uplink:   simnet.LinkSettings{MTU: mtu},
			Downlink: simnet.LinkSettings{MTU: 9000},
		})
		defer clientPacketConn.Close()
		serverPacketConn := n.NewEndpoint(serverAddr, simnet.NodeBiDiLinkSettings{
			Latency:  rtt / 2,
			Uplink:   simnet.LinkSettings{MTU: 9000},
			Downlink: simnet.LinkSettings{MTU: 9000},
		})
		defer serverPacketConn.Close()
		defer n.Close()

		serverTr := &quic.Transport{Conn: serverPacketConn, MaxUDPPayloadSize: 9000}
		defer serverTr.Close()
		ln, err := serverTr.Listen(getTLSConfig(), getQuicConfig(nil))
		require.NoError(t, err)
		defer ln.Close()

		var clientEvents events.Recorder
		clientTr := &quic.Transport{Conn: clientPacketConn, MaxUDPPayloadSize: 9000}
		defer clientTr.Close()
		conn, err := clientTr.Dial(
			context.Background(),
			serverAddr,
			getTLSClientConfig(),
			getQuicConfig(&quic.Config{Tracer: newTracer(&clientEvents)}),
		)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")

		serverConn, err := ln.Accept(context.Background())
		require.NoError(t, err)
		defer serverConn.CloseWithError(0, "")

		go func() {
			for {
				str, err := serverConn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func() {
					defer str.Close()
					io.Copy(str, str)
				}()
			}
		}()

		// Transfer data long enough for Path MTU Discovery to finish.
		// Probe packets are sent every 5 RTTs.
		start := time.Now()
		for time.Since(start) < 200*rtt {
			str, err := conn.OpenStream()
			require.NoError(t, err)
			_, err = str.Write(PRData)
			require.NoError(t, err)
			require.NoError(t, str.Close())
			data, err := io.ReadAll(str)
			require.NoError(t, err)
			require.Equal(t, PRData, data)
		}

		var mtus []int
		for _, ev := range clientEvents.Events(qlog.MTUUpdated{}) {
			mtus = append(mtus, ev.(qlog.MTUUpdated).Value)
		}
		require.NotEmpty(t, mtus)
		t.Logf("client MTUs: %v", mtus)
		clientMTU := slices.Max(mtus)
		require.LessOrEqual(t, clientMTU, mtu)
		require.GreaterOrEqual(t, clientMTU, mtu-25)
	})
}
