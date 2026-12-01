package wsredis

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gomodule/redigo/redis"
)

// downPool returns a pool whose connections always fail, so Run returns
// immediately with an error, as it does while Redis is unavailable.
func downPool() *redis.Pool {
	return &redis.Pool{Dial: func() (redis.Conn, error) {
		return nil, errors.New("redis down")
	}}
}

// After several failed runs every broadcast message must still reach a
// registered connection. With one connection handler per run, registrations
// and messages are spread over different handlers and messages get lost.
func TestRunStartsConnHandlerOnce(t *testing.T) {
	received := make(chan []byte, 100)
	sub := NewSubscriber(downPool(), "test", func(_ *ConnectionData, msg []byte) error {
		received <- msg
		return nil
	})

	for i := 0; i < 5; i++ {
		err := sub.Run()
		if err == nil {
			t.Fatal("Run with Redis down returned nil error")
		}
	}

	sub.Register(&ConnectionData{})
	const total = 20
	for i := 0; i < total; i++ {
		sub.broadcast([]byte(fmt.Sprint(i)))
	}

	timeout := time.After(2 * time.Second)
	for got := 0; got < total; got++ {
		select {
		case <-received:
		case <-timeout:
			t.Fatalf("received %d of %d broadcast messages", got, total)
		}
	}
}
