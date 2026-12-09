package hysteria_test

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-quic/hysteria"
	"github.com/sagernet/sing-quic/internal/quictest"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUpdateUsersDuringAuth(t *testing.T) {
	serverTLS, clientTLS := quictest.TLS(t)
	service, err := hysteria.NewService[string](hysteria.ServiceOptions{
		Context:    context.Background(),
		Logger:     logger.NOP(),
		SendBPS:    1 << 20,
		ReceiveBPS: 1 << 20,
		TLSConfig:  serverTLS,
		Handler:    quictest.UserEcho{},
	})
	if err != nil {
		t.Fatal(err)
	}
	update := func(users []string) {
		passwords := make([]string, len(users))
		for i, user := range users {
			passwords[i] = quictest.Password(user)
		}
		service.UpdateUsers(users, passwords)
	}
	update([]string{quictest.User})
	conn, address := quictest.ListenUDP(t)
	if err = service.Start(conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })

	quictest.ChurnUsers(t, update)
	quictest.Dial(t, 16, func() (net.Conn, error) {
		client, err := hysteria.NewClient(hysteria.ClientOptions{
			Context:       context.Background(),
			Dialer:        N.SystemDialer,
			Logger:        logger.NOP(),
			ServerAddress: address,
			SendBPS:       1 << 20,
			ReceiveBPS:    1 << 20,
			Password:      quictest.Password(quictest.User),
			TLSConfig:     clientTLS.Clone(),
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
