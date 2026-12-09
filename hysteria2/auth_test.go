package hysteria2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing-quic/internal/quictest"
	"github.com/sagernet/sing/common/logger"
)

// HTTP/3 serves each request of a connection on its own goroutine, and the
// stream dispatcher reads the authenticated state from others. With Rx=0 and
// the server ignoring client bandwidth, auth stops before touching the QUIC
// connection, so the session needs none here.
func TestConcurrentAuthRequests(t *testing.T) {
	serverTLS, _ := quictest.TLS(t)
	service, err := NewService[string](ServiceOptions{
		Context:               context.Background(),
		Logger:                logger.NOP(),
		SendBPS:               1 << 20,
		ReceiveBPS:            1 << 20,
		IgnoreClientBandwidth: true,
		TLSConfig:             serverTLS,
		MasqueradeHandler:     http.NotFoundHandler(),
	})
	if err != nil {
		t.Fatal(err)
	}
	users := []string{"alice", "bob"}
	service.UpdateUsers(users, []string{quictest.Password("alice"), quictest.Password("bob")})
	session := &serverSession[string]{
		Service:    service,
		ctx:        context.Background(),
		connDone:   make(chan struct{}),
		udpConnMap: make(map[uint32]*udpPacketConn),
	}

	var wait sync.WaitGroup
	for i := range 16 {
		wait.Add(2)
		go func() {
			defer wait.Done()
			request := httptest.NewRequest(http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
			protocol.AuthRequestToHeader(request.Header, protocol.AuthRequest{Auth: quictest.Password(users[i%2])})
			session.ServeHTTP(httptest.NewRecorder(), request)
		}()
		go func() {
			defer wait.Done()
			_, _ = session.dispatchStream(0, nil, nil)
		}()
	}
	wait.Wait()
	if user := session.authUser; user != "alice" && user != "bob" {
		t.Fatalf("authenticated as %q", user)
	}
}
