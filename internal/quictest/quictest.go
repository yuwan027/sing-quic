// Package quictest holds helpers shared by the protocol tests.
package quictest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type stdConfig struct {
	config *tls.Config
}

func (c *stdConfig) ServerName() string                  { return c.config.ServerName }
func (c *stdConfig) SetServerName(serverName string)     { c.config.ServerName = serverName }
func (c *stdConfig) NextProtos() []string                { return c.config.NextProtos }
func (c *stdConfig) SetNextProtos(nextProto []string)    { c.config.NextProtos = nextProto }
func (c *stdConfig) HandshakeTimeout() time.Duration     { return 0 }
func (c *stdConfig) SetHandshakeTimeout(time.Duration)   {}
func (c *stdConfig) STDConfig() (*aTLS.STDConfig, error) { return c.config, nil }
func (c *stdConfig) Clone() aTLS.Config                  { return &stdConfig{c.config.Clone()} }
func (c *stdConfig) Start() error                        { return nil }
func (c *stdConfig) Close() error                        { return nil }
func (c *stdConfig) Client(net.Conn) (aTLS.Conn, error)  { return nil, E.New("not supported") }
func (c *stdConfig) Server(net.Conn) (aTLS.Conn, error)  { return nil, E.New("not supported") }

// TLS returns a self-signed server config and a client config that trusts it.
func TLS(t *testing.T, alpn ...string) (aTLS.ServerConfig, aTLS.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := &stdConfig{&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   alpn,
	}}
	client := &stdConfig{&tls.Config{
		ServerName:         "example.com",
		InsecureSkipVerify: true,
		NextProtos:         alpn,
	}}
	return server, client
}

func ListenUDP(t *testing.T) (net.PacketConn, M.Socksaddr) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return conn, M.SocksaddrFromNet(conn.LocalAddr())
}

// UserEcho writes the authenticated user name back on every TCP stream.
type UserEcho struct{}

func (UserEcho) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	user, _ := auth.UserFromContext[string](ctx)
	_, _ = io.WriteString(conn, user+"\n")
	_ = conn.Close()
}

func (UserEcho) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = conn.Close()
}

// ReadUser reads the line written by UserEcho.
func ReadUser(conn net.Conn) (string, error) {
	// Clients send the stream request with the first payload.
	if _, err := conn.Write([]byte{0}); err != nil {
		return "", err
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	content, err := io.ReadAll(conn)
	if err != nil && len(content) == 0 {
		return "", err
	}
	if len(content) == 0 || content[len(content)-1] != '\n' {
		return "", fmt.Errorf("unexpected reply %q", content)
	}
	return string(content[:len(content)-1]), nil
}

const User = "alice"

func Password(user string) string {
	return user + "-password"
}

func UUID(user string) [16]byte {
	return md5.Sum([]byte(user))
}

// ChurnUsers keeps replacing the user table with User plus a varying set of
// other users until the test ends.
func ChurnUsers(t *testing.T, update func(users []string)) {
	done := make(chan struct{})
	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		for round := 0; ; round++ {
			select {
			case <-done:
				return
			default:
			}
			users := []string{User}
			for i := range round % 8 {
				users = append(users, fmt.Sprint("extra-", round, "-", i))
			}
			update(users)
			time.Sleep(time.Millisecond)
		}
	}()
	t.Cleanup(func() {
		close(done)
		wait.Wait()
	})
}

type Client interface {
	CloseWithError(err error) error
}

type clientConn struct {
	net.Conn
	client Client
}

func (c *clientConn) Close() error {
	_ = c.Conn.Close()
	return c.client.CloseWithError(net.ErrClosed)
}

// ClientConn makes closing conn also close the client that dialed it.
func ClientConn(conn net.Conn, client Client) net.Conn {
	return &clientConn{conn, client}
}

// Dial runs clients concurrently; each one is a fresh QUIC connection, so each
// one authenticates against whatever user table is current.
func Dial(t *testing.T, clients int, dial func() (net.Conn, error)) {
	t.Helper()
	var wait sync.WaitGroup
	errs := make(chan error, clients)
	for range clients {
		wait.Add(1)
		go func() {
			defer wait.Done()
			conn, err := dial()
			if err != nil {
				errs <- err
				return
			}
			defer conn.Close()
			user, err := ReadUser(conn)
			if err != nil {
				errs <- err
			} else if user != User {
				errs <- fmt.Errorf("authenticated as %q, want %q", user, User)
			}
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
