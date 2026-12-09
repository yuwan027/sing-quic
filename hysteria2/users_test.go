package hysteria2_test

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/internal/quictest"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUpdateUsersDuringAuth(t *testing.T) {
	serverTLS, clientTLS := quictest.TLS(t)
	service, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context:           context.Background(),
		Logger:            logger.NOP(),
		TLSConfig:         serverTLS,
		Handler:           quictest.UserEcho{},
		MasqueradeHandler: http.NotFoundHandler(),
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
		client, err := hysteria2.NewClient(hysteria2.ClientOptions{
			Context:       context.Background(),
			Dialer:        N.SystemDialer,
			Logger:        logger.NOP(),
			ServerAddress: address,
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
