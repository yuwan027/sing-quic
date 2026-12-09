package tuic_test

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/internal/quictest"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

// A client with a valid account sends several authentication streams at
// once. The server handles each on its own goroutine; all of them must get
// past the "already authenticated" check before any finishes, which used to
// close authDone twice and crash the process.
func TestConcurrentAuthenticationStreams(t *testing.T) {
	serverTLS, clientTLS := quictest.TLS(t, "h3")
	service, err := tuic.NewService[string](tuic.ServiceOptions{
		Context:   context.Background(),
		Logger:    logger.NOP(),
		TLSConfig: serverTLS,
		Handler:   quictest.UserEcho{},
	})
	if err != nil {
		t.Fatal(err)
	}
	userUUID := quictest.UUID(quictest.User)
	service.UpdateUsers([]string{quictest.User}, [][16]byte{userUUID}, []string{quictest.Password(quictest.User)})
	conn, address := quictest.ListenUDP(t)
	if err = service.Start(conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })

	for range 10 {
		authenticateConcurrently(t, address, clientTLS, userUUID, 8)
	}

	// The service is still up and serves a normal client.
	quictest.Dial(t, 1, func() (net.Conn, error) {
		client, err := tuic.NewClient(tuic.ClientOptions{
			Context:       context.Background(),
			Dialer:        N.SystemDialer,
			ServerAddress: address,
			TLSConfig:     clientTLS.Clone(),
			UUID:          userUUID,
			Password:      quictest.Password(quictest.User),
		})
		if err != nil {
			return nil, err
		}
		conn, err := client.DialConn(context.Background(), M.ParseSocksaddr("example.com:80"))
		if err != nil {
			client.CloseWithError(err)
			return nil, err
		}
		return quictest.ClientConn(conn, client), nil
	})
}

func authenticateConcurrently(t *testing.T, address M.Socksaddr, clientTLS aTLS.Config, userUUID [16]byte, streams int) {
	t.Helper()
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := qtls.Dial(ctx, udpConn, address.UDPAddr(), clientTLS.Clone(), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState()
	token, err := state.TLS.ExportKeyingMaterial(string(userUUID[:]), []byte(quictest.Password(quictest.User)), 32)
	if err != nil {
		t.Fatal(err)
	}
	request := append([]byte{tuic.Version, tuic.CommandAuthenticate}, userUUID[:]...)
	request = append(request, token...)

	opened := make([]*quic.SendStream, streams)
	for i := range opened {
		stream, err := conn.OpenUniStream()
		if err != nil {
			t.Fatal(err)
		}
		// Only the header: the server checks whether it is authenticated
		// already, then waits for the rest.
		if _, err = stream.Write(request[:2]); err != nil {
			t.Fatal(err)
		}
		opened[i] = stream
	}
	time.Sleep(50 * time.Millisecond)
	var wait sync.WaitGroup
	for _, stream := range opened {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, _ = stream.Write(request[2:])
			_ = stream.Close()
		}()
	}
	wait.Wait()
	time.Sleep(50 * time.Millisecond)
}
