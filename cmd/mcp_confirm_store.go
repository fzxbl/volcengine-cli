package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// resultKeyTTL bounds how long a published decision lingers in Redis.
const resultKeyTTL = 10 * time.Minute

type pendingRecord struct {
	DeviceLogin  bool `json:",omitempty"`
	Requester    string
	Recipient    string `json:",omitempty"`
	IdentityType string `json:",omitempty"`
	Product      string
	Action       string
	Region       string
	// Params 是发卡时脱敏并截断后的参数摘要，供点击后原地重建「原卡内容」，
	// 无需把展示字段塞进按钮 value。
	Params string
	// Purpose 是发卡时截断后的调用目的，供结果卡原样重建；旧记录没有该字段。
	Purpose string `json:",omitempty"`
}

type confirmDecision struct {
	Approved bool
	Operator string
}

type pendingStore interface {
	CreatePending(ctx context.Context, token string, rec pendingRecord, ttl time.Duration) error
	GetPending(ctx context.Context, token string) (pendingRecord, bool, error)
	Wait(ctx context.Context, token string, timeout time.Duration) (confirmDecision, error)
	// PublishResult 投递决策并返回收到通知的在线等待者数量（0 表示没有活跃等待者，
	// 即决策「未落地」，回调据此显示「已超时」而非谎报已同意/已拒绝）。
	PublishResult(ctx context.Context, token string, d confirmDecision) (int64, error)
}

type redisPendingStore struct {
	client    redis.UniversalClient
	keyPrefix string
}

func newRedisPendingStore(client redis.UniversalClient, keyPrefix string) *redisPendingStore {
	return &redisPendingStore{client: client, keyPrefix: keyPrefix}
}

func (s *redisPendingStore) pendingKey(token string) string { return s.keyPrefix + "pending:" + token }
func (s *redisPendingStore) resultKey(token string) string  { return s.keyPrefix + "result:" + token }
func (s *redisPendingStore) channel(token string) string    { return s.keyPrefix + "confirm:" + token }

func (s *redisPendingStore) CreatePending(ctx context.Context, token string, rec pendingRecord, ttl time.Duration) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.client.Set(ctx, s.pendingKey(token), data, ttl).Err()
}

func (s *redisPendingStore) GetPending(ctx context.Context, token string) (pendingRecord, bool, error) {
	var rec pendingRecord
	data, err := s.client.Get(ctx, s.pendingKey(token)).Bytes()
	if errors.Is(err, redis.Nil) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return rec, false, err
	}
	return rec, true, nil
}

// PublishResult stores the decision once (SET NX with TTL) and notifies waiters.
// A repeated call does not overwrite the first decision. It returns the number of
// subscribers that received the notification: 0 means no live waiter, so the
// decision did not land (the waiter already timed out) and the caller must not
// report it as applied.
func (s *redisPendingStore) PublishResult(ctx context.Context, token string, d confirmDecision) (int64, error) {
	data, err := json.Marshal(d)
	if err != nil {
		return 0, err
	}
	if err := s.client.SetNX(ctx, s.resultKey(token), data, resultKeyTTL).Err(); err != nil {
		return 0, err
	}
	return s.client.Publish(ctx, s.channel(token), data).Result()
}

// Wait blocks until a decision arrives, the timeout elapses or ctx is done.
// It subscribes before reading the result key so a result published earlier is not missed.
// Timeout and cancellation fail closed (Approved=false with an error).
func (s *redisPendingStore) Wait(ctx context.Context, token string, timeout time.Duration) (confirmDecision, error) {
	return s.waitAfterSubscribe(ctx, token, timeout, nil)
}

// Register the waiter before delivering a login card. An immediate click must
// not be reported as expired while the message send is still in flight.
func (s *redisPendingStore) waitAfterSubscribe(ctx context.Context, token string, timeout time.Duration, send func() error) (confirmDecision, error) {
	sub := s.client.Subscribe(ctx, s.channel(token))
	defer sub.Close()
	// Block until the SUBSCRIBE is confirmed by the server.
	if _, err := sub.Receive(ctx); err != nil {
		if ctx.Err() != nil {
			return confirmDecision{}, fmt.Errorf("confirmation wait canceled: %w", ctx.Err())
		}
		return confirmDecision{}, fmt.Errorf("subscribe confirmation channel: %w", err)
	}

	if send != nil {
		if err := send(); err != nil {
			return confirmDecision{}, err
		}
	}
	// Subscribed: now a result published before the subscription is found via the key.
	data, err := s.client.Get(ctx, s.resultKey(token)).Bytes()
	if err == nil {
		return decodeDecision(data)
	}
	if !errors.Is(err, redis.Nil) {
		if ctx.Err() != nil {
			return confirmDecision{}, fmt.Errorf("confirmation wait canceled: %w", ctx.Err())
		}
		return confirmDecision{}, fmt.Errorf("read confirmation result: %w", err)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ch := sub.Channel()
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return confirmDecision{}, errors.New("confirmation subscription closed")
			}
			// The payload is only a wakeup signal. The SETNX-stored value is the
			// authoritative first decision, so re-read it instead of trusting the message.
			data, err := s.client.Get(ctx, s.resultKey(token)).Bytes()
			if err != nil {
				if ctx.Err() != nil {
					return confirmDecision{}, fmt.Errorf("confirmation wait canceled: %w", ctx.Err())
				}
				return confirmDecision{}, fmt.Errorf("read confirmation result: %w", err)
			}
			return decodeDecision(data)
		case <-timer.C:
			return confirmDecision{}, fmt.Errorf("confirmation wait timeout after %s", timeout)
		case <-ctx.Done():
			return confirmDecision{}, fmt.Errorf("confirmation wait canceled: %w", ctx.Err())
		}
	}
}

func decodeDecision(data []byte) (confirmDecision, error) {
	var d confirmDecision
	if err := json.Unmarshal(data, &d); err != nil {
		return confirmDecision{}, fmt.Errorf("decode confirmation result: %w", err)
	}
	return d, nil
}
