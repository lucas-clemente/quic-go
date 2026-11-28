package quic

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestPathManagerOutgoingPathProbing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pm := newPathManagerOutgoing(
			nil,
			func(id pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}), true
			},
			func(id pathID) { t.Fatal("didn't expect any connection ID to be retired") },
			nil,
			func() {},
		)

		_, _, _, ok := pm.NextPathToProbe()
		require.False(t, ok)

		tr1 := &Transport{}
		enabledID := invalidPathID
		p := pm.NewPath(tr1, time.Second, func(id pathID) { enabledID = id })
		require.ErrorIs(t, p.Switch(), ErrPathNotValidated)

		errChan := make(chan error, 1)
		go func() { errChan <- p.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		require.Equal(t, invalidPathID, enabledID)
		tr, ok := pm.Transport(p.id)
		require.True(t, ok)
		require.Same(t, tr1, tr)
		connID, f, tr, ok := pm.NextPathToProbe()
		require.True(t, ok)
		require.Same(t, tr1, tr)
		require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}), connID)
		require.IsType(t, &wire.PathChallengeFrame{}, f.Frame)
		pc := f.Frame.(*wire.PathChallengeFrame)
		require.Equal(t, p.id, enabledID)

		_, _, _, ok = pm.NextPathToProbe()
		require.False(t, ok)

		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		// acking the frame doesn't complete path validation...
		f.Handler.OnAcked(f.Frame)
		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		require.ErrorIs(t, p.Switch(), ErrPathNotValidated)
		_, _, ok = pm.ShouldSwitchPath()
		require.False(t, ok)

		// ... neither does receiving a random PATH_RESPONSE...
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: [8]byte{'f', 'o', 'o', 'f', 'o', 'o'}})
		f.Handler.OnAcked(f.Frame) // doesn't do anything
		f.Handler.OnLost(f.Frame)  // doesn't do anything
		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}

		// ... only receiving the corresponding PATH_RESPONSE does
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: pc.Data})

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}

		// receiving it multiple times is ok
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: pc.Data})

		// probing the path again requires a PATH_RESPONSE for the new PATH_CHALLENGE
		go func() { errChan <- p.Probe(context.Background()) }()
		synctest.Wait()
		_, f, _, ok = pm.NextPathToProbe()
		require.True(t, ok)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: pc.Data})
		synctest.Wait()
		select {
		case <-errChan:
			t.Fatal("should still be probing")
		default:
		}
		require.ErrorIs(t, p.Switch(), ErrPathNotValidated)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("timeout")
		}

		// now switch to the other path
		_, _, ok = pm.ShouldSwitchPath()
		require.False(t, ok)
		require.NoError(t, p.Switch())
		// the active path can't be closed
		require.EqualError(t, p.Close(), "cannot close active path")
		id, switchToTransport, ok := pm.ShouldSwitchPath()
		require.True(t, ok)
		require.Equal(t, pathID(1), id)
		require.Same(t, tr1, switchToTransport)
	})
}

func TestPathManagerOutgoingRetransmissions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
			protocol.ParseConnectionID([]byte{2, 3, 4, 5, 6, 7, 8, 9}),
		}
		var retiredConnIDs []protocol.ConnectionID
		scheduledSending := make(chan struct{}, 20)
		pm := newPathManagerOutgoing(
			nil,
			func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
			func(id pathID) { retiredConnIDs = append(retiredConnIDs, connIDs[id]) },
			nil,
			func() { scheduledSending <- struct{}{} },
		)

		_, _, _, ok := pm.NextPathToProbe()
		require.False(t, ok)

		tr1 := &Transport{}
		const initialRTT = 5 * time.Millisecond
		p := pm.NewPath(tr1, initialRTT, func(pathID) {})

		pathChallengeChan := make(chan [8]byte)
		done := make(chan struct{})
		defer close(done)
		go func() {
			for {
				select {
				case <-scheduledSending:
				case <-done:
					return
				}
				_, f, _, ok := pm.NextPathToProbe()
				if !ok {
					// should never happen
					pathChallengeChan <- [8]byte{}
					continue
				}
				pathChallengeChan <- f.Frame.(*wire.PathChallengeFrame).Data
			}
		}()

		errChan := make(chan error, 1)
		go func() { errChan <- p.Probe(context.Background()) }()

		start := time.Now()
		type result struct {
			pc   *[8]byte
			took time.Duration
		}
		var results []result
		for range 4 {
			select {
			case <-errChan:
				t.Fatal("probing should not have completed")
			case pc := <-pathChallengeChan:
				results = append(results, result{pc: &pc, took: time.Since(start)})
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
		}

		for i, r1 := range results {
			require.NotNil(t, r1.pc)
			if i > 0 {
				took := r1.took - results[i-1].took
				t.Log("took", took)
				require.Equal(t, took, initialRTT<<(i-1))
			}
			for j, r2 := range results {
				if i == j {
					continue
				}
				require.NotEqual(t, r1.pc, r2.pc)
			}
		}

		// receiving a PATH_RESPONSE for any of the PATH_CHALLENGES completes path validation
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: *results[2].pc})

		synctest.Wait()

		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("probing should have completed")
		}

		// It is valid to probe again
		results = results[:0]
		ctx, cancel := context.WithCancel(context.Background())
		go func() { errChan <- p.Probe(ctx) }()

		synctest.Wait()

		for range 2 {
			select {
			case err := <-errChan:
				require.NoError(t, err)
			case pc := <-pathChallengeChan:
				results = append(results, result{pc: &pc, took: time.Since(start)})
			case <-time.After(time.Second):
				t.Fatal("should have received a path challenge")
			}
		}
		// this time, don't receive a PATH_RESPONSE
		cancel()
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, context.Canceled)
		default:
			t.Fatal("should have received a context canceled error")
		}
	})
}

func TestPathManagerOutgoingAbandonPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		}
		var retiredPaths []pathID
		pm := newPathManagerOutgoing(
			nil,
			func(id pathID) (protocol.ConnectionID, bool) {
				connID := connIDs[0]
				connIDs = connIDs[1:]
				return connID, true
			},
			func(id pathID) { retiredPaths = append(retiredPaths, id) },
			nil,
			func() {},
		)

		// path abandoned before the PATH_CHALLENGE is sent out
		p1 := pm.NewPath(&Transport{}, time.Second, func(pathID) {})
		errChan := make(chan error, 1)
		go func() { errChan <- p1.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		require.NoError(t, p1.Close())
		// closing the path multiple times is ok
		require.NoError(t, p1.Close())
		require.NoError(t, p1.Close())
		_, _, _, ok := pm.NextPathToProbe()
		require.False(t, ok)

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, ErrPathClosed)
		default:
			t.Fatal("should have received a path closed error")
		}
		require.Equal(t, []pathID{p1.id}, retiredPaths)

		p2 := pm.NewPath(&Transport{}, time.Second, func(pathID) {})
		go func() { errChan <- p2.Probe(context.Background()) }()

		// wait for the path to be queued for probing
		synctest.Wait()

		connID, f, _, ok := pm.NextPathToProbe()
		require.True(t, ok)
		require.Equal(t, protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}), connID)

		require.NoError(t, p2.Close())
		require.Equal(t, []pathID{p1.id, p2.id}, retiredPaths)
		_, ok = pm.Transport(p2.id)
		require.False(t, ok)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		_, _, _, ok = pm.NextPathToProbe()
		require.False(t, ok)
		// it's not possible to switch to an abandoned path
		require.ErrorIs(t, p2.Switch(), ErrPathClosed)
	})
}

// TestPathManagerOutgoingAbandonValidatedPath tests that closing a path that has
// already been validated retires the connection ID allocated to it.
// TestPathManagerOutgoingAbandonPath covers closing a path before validation,
// which is a different case: pathChallenges is cleared once the path validates.
func TestPathManagerOutgoingAbandonValidatedPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		connIDs := []protocol.ConnectionID{
			protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		}
		var retiredPaths []pathID
		pm := newPathManagerOutgoing(
			nil,
			func(id pathID) (protocol.ConnectionID, bool) {
				if len(connIDs) == 0 {
					return protocol.ConnectionID{}, false
				}
				connID := connIDs[0]
				connIDs = connIDs[1:]
				return connID, true
			},
			func(id pathID) { retiredPaths = append(retiredPaths, id) },
			nil,
			func() {},
		)

		p := pm.NewPath(&Transport{}, time.Second, func(pathID) {})
		errChan := make(chan error, 1)
		go func() { errChan <- p.Probe(context.Background()) }()
		synctest.Wait()

		_, f, _, ok := pm.NextPathToProbe()
		require.True(t, ok)

		// Validate the path before abandoning it. This is the ordering an
		// application produces: probe, use the path, and abandon it later.
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		synctest.Wait()
		require.NoError(t, <-errChan)

		require.NoError(t, p.Close())
		require.Equal(t, []pathID{p.id}, retiredPaths,
			"the connection ID of a validated path must be retired when the path is abandoned")
	})
}

func TestPathManagerOutgoingUnregisterTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr1 := &Transport{}
		tr2 := &Transport{}
		tr3 := &Transport{}

		var unregistered []*Transport
		pm := newPathManagerOutgoing(
			tr1,
			func(id pathID) (protocol.ConnectionID, bool) {
				return protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, byte(id)}), true
			},
			func(pathID) {},
			func(tr *Transport) { unregistered = append(unregistered, tr) },
			func() {},
		)

		// Closing a probed path unregisters its Transport.
		p1 := pm.NewPath(tr2, time.Second, func(pathID) {})
		go func() { _ = p1.Probe(context.Background()) }()
		synctest.Wait()
		require.NoError(t, p1.Close())
		require.Equal(t, []*Transport{tr2}, unregistered)
		unregistered = nil

		// Multiple paths sharing the same Transport: only unregister when the last path closes.
		p2 := pm.NewPath(tr3, time.Second, func(pathID) {})
		p3 := pm.NewPath(tr3, time.Second, func(pathID) {})
		go func() { _ = p2.Probe(context.Background()) }()
		go func() { _ = p3.Probe(context.Background()) }()
		synctest.Wait()
		require.NoError(t, p2.Close())
		require.Empty(t, unregistered)
		require.NoError(t, p3.Close())
		require.Equal(t, []*Transport{tr3}, unregistered)
		unregistered = nil

		// Closing a path on tr1 while path 0 is still active must not unregister tr1.
		p4 := pm.NewPath(tr1, time.Second, func(pathID) {})
		go func() { _ = p4.Probe(context.Background()) }()
		synctest.Wait()
		require.NoError(t, p4.Close())
		require.Empty(t, unregistered)

		// Switching away from path 0 unregisters tr1 when no other path uses it.
		p5 := pm.NewPath(tr2, time.Second, func(pathID) {})
		errChan := make(chan error, 1)
		go func() { errChan <- p5.Probe(context.Background()) }()
		synctest.Wait()
		_, f, _, ok := pm.NextPathToProbe()
		require.True(t, ok)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		synctest.Wait()
		require.NoError(t, <-errChan)

		require.NoError(t, p5.Switch())
		require.Equal(t, []*Transport{tr1}, unregistered)
	})
}
