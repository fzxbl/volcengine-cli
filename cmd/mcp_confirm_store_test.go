package cmd

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestPendingStore(t *testing.T) (*redisPendingStore, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return newRedisPendingStore(client, "test:"), mr
}

func TestGetPendingRoundTrip(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	want := pendingRecord{Requester: "u1", Product: "ecs", Action: "DeleteInstance", Region: "cn-beijing"}
	if err := store.CreatePending(ctx, "tok1", want, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.GetPending(ctx, "tok1")
	if err != nil || !ok || got != want {
		t.Fatalf("got=%+v ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := store.GetPending(ctx, "missing"); err != nil || ok {
		t.Fatalf("missing: ok=%v err=%v", ok, err)
	}
}

func TestWaitReceivesPublishedApproval(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	if err := store.CreatePending(ctx, "tok2", pendingRecord{Requester: "u"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = store.PublishResult(ctx, "tok2", confirmDecision{Approved: true, Operator: "op1"})
	}()
	d, err := store.Wait(ctx, "tok2", 5*time.Second)
	if err != nil || !d.Approved || d.Operator != "op1" {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestWaitRaceResultBeforeSubscribe(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	if _, err := store.PublishResult(ctx, "tok3", confirmDecision{Approved: true, Operator: "early"}); err != nil {
		t.Fatal(err)
	}
	d, err := store.Wait(ctx, "tok3", 2*time.Second)
	if err != nil || !d.Approved || d.Operator != "early" {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestPublishResultIsOneShot(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	_, _ = store.PublishResult(ctx, "tok5", confirmDecision{Approved: false, Operator: "first"})
	_, _ = store.PublishResult(ctx, "tok5", confirmDecision{Approved: true, Operator: "second"})
	d, err := store.Wait(ctx, "tok5", time.Second)
	if err != nil || d.Approved || d.Operator != "first" {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestWaitTimeoutReturnsReject(t *testing.T) {
	store, _ := newTestPendingStore(t)
	d, err := store.Wait(context.Background(), "tok4", 300*time.Millisecond)
	if d.Approved || err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestWaitContextCancelReturnsReject(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	d, err := store.Wait(ctx, "tok6", 5*time.Second)
	if d.Approved || err == nil || !strings.Contains(err.Error(), "cancel") {
		t.Fatalf("d=%+v err=%v", d, err)
	}
}

func TestWaitLiveWaiterFirstDecisionWins(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	if err := store.CreatePending(ctx, "tok7", pendingRecord{Requester: "u"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	type res struct {
		d   confirmDecision
		err error
	}
	out := make(chan res, 1)
	go func() {
		d, err := store.Wait(ctx, "tok7", 5*time.Second)
		out <- res{d, err}
	}()
	time.Sleep(300 * time.Millisecond) // let Wait block in select
	_, _ = store.PublishResult(ctx, "tok7", confirmDecision{Approved: false, Operator: "first"})
	_, _ = store.PublishResult(ctx, "tok7", confirmDecision{Approved: true, Operator: "second"})
	r := <-out
	if r.err != nil || r.d.Approved || r.d.Operator != "first" {
		t.Fatalf("d=%+v err=%v", r.d, r.err)
	}
}

// A live waiter must trust the stored (SETNX) value, not the published payload.
func TestWaitIgnoresConflictingPublishedPayload(t *testing.T) {
	store, _ := newTestPendingStore(t)
	ctx := context.Background()
	out := make(chan confirmDecision, 1)
	go func() {
		d, _ := store.Wait(ctx, "tok8", 5*time.Second)
		out <- d
	}()
	time.Sleep(300 * time.Millisecond)
	if err := store.client.Set(ctx, store.resultKey("tok8"), `{"Approved":false,"Operator":"stored"}`, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.client.Publish(ctx, store.channel("tok8"), `{"Approved":true,"Operator":"forged"}`).Err(); err != nil {
		t.Fatal(err)
	}
	d := <-out
	if d.Approved || d.Operator != "stored" {
		t.Fatalf("d=%+v", d)
	}
}
