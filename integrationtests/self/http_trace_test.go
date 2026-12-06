package self_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

func TestHTTPClientTrace(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/client-trace", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusContinue)
	})
	// This test uses real sockets, since it traces the DNS lookup and dialing of the http3.Transport.
	port := startHTTPServer(t, newUDPConnLocalhost(t), mux)

	buf := make([]byte, 1)
	type event struct {
		Key  string
		Args any
	}
	eventQueue := make(chan event, 100)
	wait100Continue := false
	trace := httptrace.ClientTrace{
		GetConn:              func(hostPort string) { eventQueue <- event{Key: "GetConn", Args: hostPort} },
		GotConn:              func(info httptrace.GotConnInfo) { eventQueue <- event{Key: "GotConn", Args: info} },
		GotFirstResponseByte: func() { eventQueue <- event{Key: "GotFirstResponseByte"} },
		Got100Continue:       func() { eventQueue <- event{Key: "Got100Continue"} },
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			eventQueue <- event{Key: "Got1xxResponse", Args: code}
			return nil
		},
		DNSStart: func(di httptrace.DNSStartInfo) { eventQueue <- event{Key: "DNSStart", Args: di} },
		DNSDone:  func(di httptrace.DNSDoneInfo) { eventQueue <- event{Key: "DNSDone", Args: di} },
		ConnectStart: func(network, addr string) {
			eventQueue <- event{Key: "ConnectStart", Args: map[string]string{"network": network, "addr": addr}}
		},
		ConnectDone: func(network, addr string, err error) {
			eventQueue <- event{Key: "ConnectDone", Args: map[string]any{"network": network, "addr": addr, "err": err}}
		},
		TLSHandshakeStart: func() { eventQueue <- event{Key: "TLSHandshakeStart"} },
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			eventQueue <- event{Key: "TLSHandshakeDone", Args: map[string]any{"state": state, "err": err}}
		},
		WroteHeaderField: func(key string, value []string) {
			if key != ":authority" {
				return
			}
			eventQueue <- event{Key: "WroteHeaderField", Args: value[0]}
		},
		WroteHeaders:    func() { eventQueue <- event{Key: "WroteHeaders"} },
		Wait100Continue: func() { wait100Continue = true },
		WroteRequest:    func(i httptrace.WroteRequestInfo) { eventQueue <- event{Key: "WroteRequest", Args: i} },
	}
	ctx := httptrace.WithClientTrace(context.Background(), &trace)

	tr := &http3.Transport{
		TLSClientConfig: getTLSClientConfigWithoutServerName(),
		QUICConfig:      getQuicConfig(nil),
	}
	t.Cleanup(func() { tr.Close() })
	cl := &http.Client{Transport: tr}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("https://localhost:%d/client-trace", port), nil)
	require.NoError(t, err)
	resp, err := cl.Do(req)
	close(eventQueue)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	events := make([]string, 0, len(eventQueue))
	for e := range eventQueue {
		events = append(events, e.Key)
		switch e.Key {
		case "GetConn":
			require.Equal(t, fmt.Sprintf("localhost:%d", port), e.Args.(string))
		case "GotConn":
			info := e.Args.(httptrace.GotConnInfo)
			require.Equal(t, fmt.Sprintf("127.0.0.1:%d", port), info.Conn.RemoteAddr().String())
			host, _, err := net.SplitHostPort(info.Conn.LocalAddr().String())
			require.NoError(t, err)
			require.Contains(t, []string{"::", "0.0.0.0"}, host)
			require.Panics(t, func() { info.Conn.Close() })
			require.Panics(t, func() { info.Conn.Read(buf) })
			require.Panics(t, func() { info.Conn.Write(buf) })
			require.Panics(t, func() { info.Conn.SetDeadline(time.Now()) })
			require.Panics(t, func() { info.Conn.SetReadDeadline(time.Now()) })
			require.Panics(t, func() { info.Conn.SetWriteDeadline(time.Now()) })
		case "Got1xxResponse":
			require.Equal(t, 100, e.Args.(int))
		case "DNSStart":
			require.Equal(t, "localhost", e.Args.(httptrace.DNSStartInfo).Host)
		case "DNSDone":
			require.Condition(t, func() bool {
				localhost := net.IPv4(127, 0, 0, 1)
				localhostTo16 := localhost.To16()
				for _, addr := range e.Args.(httptrace.DNSDoneInfo).Addrs {
					if addr.IP.Equal(localhost) || addr.IP.Equal(localhostTo16) {
						return true
					}
				}
				return false
			})
		case "ConnectStart":
			require.Equal(t, "udp", e.Args.(map[string]string)["network"])
			require.Equal(t, fmt.Sprintf("127.0.0.1:%d", port), e.Args.(map[string]string)["addr"])
		case "ConnectDone":
			require.Equal(t, "udp", e.Args.(map[string]any)["network"])
			require.Equal(t, fmt.Sprintf("127.0.0.1:%d", port), e.Args.(map[string]any)["addr"])
			require.Nil(t, e.Args.(map[string]any)["err"])
		case "TLSHandshakeDone":
			require.Nil(t, e.Args.(map[string]any)["err"])
			state := e.Args.(map[string]any)["state"].(tls.ConnectionState)
			require.Len(t, state.PeerCertificates, 1)
			require.Equal(t, "localhost", state.PeerCertificates[0].DNSNames[0])
		case "WroteHeaderField":
			require.Equal(t, fmt.Sprintf("localhost:%d", port), e.Args.(string))
		case "WroteRequest":
			require.NoError(t, e.Args.(httptrace.WroteRequestInfo).Err)
		}
	}
	require.Equal(t,
		[]string{
			"GetConn", "DNSStart", "DNSDone", "ConnectStart", "TLSHandshakeStart", "TLSHandshakeDone",
			"ConnectDone", "GotConn", "WroteHeaderField", "WroteHeaders", "WroteRequest",
			"GotFirstResponseByte", "Got1xxResponse", "Got100Continue",
		}, events)
	require.Falsef(t, wait100Continue, "wait 100 continue") // Note: not supported Expect: 100-continue
}

func TestHTTPClientTrace0RTT(t *testing.T) {
	for _, outcome := range []string{"accepted", "rejected", "handshake failure"} {
		t.Run(outcome, func(t *testing.T) {
			unblock := make(chan struct{})
			release := sync.OnceFunc(func() { close(unblock) })
			defer release()
			port := startHTTPServer(t, newUDPConnLocalhost(t), http.NewServeMux(), func(s *http3.Server) {
				conf := s.TLSConfig
				conf.SetSessionTicketKeys([][32]byte{{1}})
				conf.UnwrapSession = func(ticket []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
					<-unblock
					ss, err := conf.DecryptTicket(ticket, cs)
					if ss != nil && outcome == "rejected" {
						ss.EarlyData = false
					}
					return ss, err
				}
			})
			url := fmt.Sprintf("https://localhost:%d/", port)
			tlsConf := getTLSClientConfigWithoutServerName()
			puts := make(chan string, 4)
			tlsConf.ClientSessionCache = newClientSessionCache(tls.NewLRUClientSessionCache(1), nil, puts)
			first := &http3.Transport{TLSClientConfig: tlsConf}
			t.Cleanup(func() { first.Close() })
			req, err := http.NewRequest(http.MethodGet, url, nil)
			require.NoError(t, err)
			resp, err := first.RoundTrip(req)
			require.NoError(t, err)
			resp.Body.Close()
			select {
			case <-puts:
			case <-time.After(time.Second):
				t.Fatal("did not receive session ticket")
			}

			tr := &http3.Transport{TLSClientConfig: tlsConf.Clone()}
			if outcome == "handshake failure" {
				tr.TLSClientConfig.VerifyConnection = func(tls.ConnectionState) error {
					return errors.New("test handshake failure")
				}
			}
			t.Cleanup(func() { tr.Close() })
			type result struct {
				request int
				state   tls.ConnectionState
				err     error
			}
			done := make(chan result, 2)
			wrote := make(chan struct{}, 2)
			responses := make(chan error, 2)
			for i := range 2 {
				trace := &httptrace.ClientTrace{
					TLSHandshakeDone: func(state tls.ConnectionState, err error) { done <- result{i, state, err} },
					WroteRequest:     func(httptrace.WroteRequestInfo) { wrote <- struct{}{} },
				}
				req, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http3.MethodGet0RTT, url, nil)
				require.NoError(t, err)
				go func() {
					resp, err := tr.RoundTrip(req)
					if resp != nil {
						resp.Body.Close()
					}
					responses <- err
				}()
				select {
				case <-wrote:
				case <-time.After(time.Second):
					t.Fatal("request did not use early data")
				}
			}
			select {
			case <-done:
				t.Fatal("TLSHandshakeDone called while the handshake was blocked")
			default:
			}
			release()
			select {
			case got := <-done:
				require.Zero(t, got.request, "handshake belongs to the request that started the dial")
				if outcome == "handshake failure" {
					require.ErrorContains(t, got.err, "test handshake failure")
				} else {
					require.NoError(t, got.err)
					require.True(t, got.state.HandshakeComplete)
					require.True(t, got.state.DidResume)
				}
			case <-time.After(time.Second):
				t.Fatal("missing TLSHandshakeDone")
			}
			for range 2 {
				err := <-responses
				switch outcome {
				case "accepted":
					require.NoError(t, err)
				case "rejected":
					require.ErrorIs(t, err, quic.Err0RTTRejected)
				default:
					require.Error(t, err)
				}
			}
			require.Empty(t, done)
		})
	}
}
