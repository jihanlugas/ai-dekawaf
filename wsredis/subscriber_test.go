package wsredis

import (
	"context"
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

// fakeRetryClock replaces the retry wait and elapsed-time functions, records
// every wait and cancels ctx after stopAfter waits.
func fakeRetryClock(t *testing.T, stopAfter int, elapsed func(run int) time.Duration) (context.Context, *[]time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var waits []time.Duration
	origWait, origSince := runRetryWait, runRetrySince
	t.Cleanup(func() { runRetryWait, runRetrySince = origWait, origSince })
	run := 0
	runRetrySince = func(time.Time) time.Duration {
		run++
		return elapsed(run)
	}
	runRetryWait = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		if len(waits) == stopAfter {
			cancel()
		}
		return ctx.Err()
	}
	return ctx, &waits
}

func TestRunWithRetryBacksOffAndCaps(t *testing.T) {
	ctx, waits := fakeRetryClock(t, 7, func(int) time.Duration { return 0 })
	sub := NewSubscriber(downPool(), "test")

	done := make(chan struct{})
	go func() {
		sub.RunWithRetry(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunWithRetry did not stop after ctx was cancelled")
	}

	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	if fmt.Sprint(*waits) != fmt.Sprint(want) {
		t.Fatalf("waits = %v, want %v", *waits, want)
	}
}

func TestRunWithRetryResetsAfterHealthyRun(t *testing.T) {
	// The 4th run stays up longer than the maximum backoff before failing.
	ctx, waits := fakeRetryClock(t, 6, func(run int) time.Duration {
		if run == 4 {
			return time.Minute
		}
		return 0
	})
	NewSubscriber(downPool(), "test").RunWithRetry(ctx)

	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 1 * time.Second, 2 * time.Second, 4 * time.Second}
	if fmt.Sprint(*waits) != fmt.Sprint(want) {
		t.Fatalf("waits = %v, want %v", *waits, want)
	}
}

func TestHandleMessageBroadcastsOnlyValidJSON(t *testing.T) {
	sub := NewSubscriber(downPool(), "test")
	for _, data := range []string{`not json`, `{"project_id":"p1"}`, `{"broken":`, `[1,2]`} {
		sub.handleMessage([]byte(data))
	}
	var got []string
	for len(sub.messages) > 0 {
		got = append(got, string(<-sub.messages))
	}
	if fmt.Sprint(got) != fmt.Sprint([]string{`{"project_id":"p1"}`, `[1,2]`}) {
		t.Fatalf("broadcast %q, want only the valid JSON messages", got)
	}
}
