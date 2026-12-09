package tuic_test

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-quic/internal/quictest"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUpdateUsersDuringAuth(t *testing.T) {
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
	update := func(users []string) {
		uuids := make([][16]byte, len(users))
		passwords := make([]string, len(users))
		for i, user := range users {
			uuids[i] = quictest.UUID(user)
			passwords[i] = quictest.Password(user)
		}
		service.UpdateUsers(users, uuids, passwords)
	}
	update([]string{quictest.User})
	conn, address := quictest.ListenUDP(t)
	if err = service.Start(conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })

	quictest.ChurnUsers(t, update)
	quictest.Dial(t, 16, func() (net.Conn, error) {
		client, err := tuic.NewClient(tuic.ClientOptions{
			Context:       context.Background(),
			Dialer:        N.SystemDialer,
			ServerAddress: address,
			TLSConfig:     clientTLS.Clone(),
			UUID:          quictest.UUID(quictest.User),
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
