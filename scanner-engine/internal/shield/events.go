package shield

import (
	"context"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"skryx/scanner/models"
)

const (
	eventQueueSize     = 4096
	eventBatchSize     = 128
	eventFlushInterval = 500 * time.Millisecond
	eventInsertTimeout = 5 * time.Second
	eventHitWait       = 100 * time.Millisecond
	passSampleRate     = 0.01
)

// EventStore 是事件异步落库能力。
type EventStore interface {
	InsertShieldEvents(ctx context.Context, events []*models.ShieldEvent) error
}

// EventWriter 有界异步写入防护事件：通过事件按 1% 采样，命中/阻断事件不采样。
type EventWriter struct {
	store       EventStore
	log         *zap.Logger
	queue       chan *models.ShieldEvent
	sampleRate  float64
	droppedPass atomic.Int64
	droppedHit  atomic.Int64
	droppedIns  atomic.Int64
	inserted    atomic.Int64

	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	done      chan struct{}
}

func NewEventWriter(store EventStore, log *zap.Logger) *EventWriter {
	return &EventWriter{
		store:      store,
		log:        log,
		queue:      make(chan *models.ShieldEvent, eventQueueSize),
		sampleRate: passSampleRate,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// Start 启动后台批量写入。
func (w *EventWriter) Start(ctx context.Context) {
	w.startOnce.Do(func() {
		go w.loop(ctx)
	})
}

// Record 非阻塞投递事件；队列满时通过事件短暂等待后降级丢弃。
func (w *EventWriter) Record(event *models.ShieldEvent) {
	if event == nil {
		return
	}
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now()
	}
	if event.Action == "pass" {
		event.SampleRate = w.sampleRate
		if rand.Float64() > w.sampleRate {
			return
		}
		event.Sampled = true
		select {
		case w.queue <- event:
		default:
			w.droppedPass.Add(1)
		}
		return
	}
	event.SampleRate = 1
	event.Sampled = false
	select {
	case w.queue <- event:
	case <-time.After(eventHitWait):
		w.droppedHit.Add(1)
	}
}

// Close 停止接收并刷出剩余事件。
func (w *EventWriter) Close(ctx context.Context) {
	w.stopOnce.Do(func() { close(w.stop) })
	select {
	case <-w.done:
	case <-ctx.Done():
	}
}

// Dropped 返回事件丢弃总数。
func (w *EventWriter) Dropped() int64 {
	return w.droppedPass.Load() + w.droppedHit.Load() + w.droppedIns.Load()
}

// DroppedByKind 按 kind 返回丢弃计数：采样通过、命中、写入失败。
func (w *EventWriter) DroppedByKind() (pass, hit, insert int64) {
	return w.droppedPass.Load(), w.droppedHit.Load(), w.droppedIns.Load()
}

func (w *EventWriter) Inserted() int64 { return w.inserted.Load() }

func (w *EventWriter) loop(ctx context.Context) {
	defer close(w.done)
	batch := make([]*models.ShieldEvent, 0, eventBatchSize)
	ticker := time.NewTicker(eventFlushInterval)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		items := make([]*models.ShieldEvent, len(batch))
		copy(items, batch)
		batch = batch[:0]
		insertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), eventInsertTimeout)
		defer cancel()
		if err := w.store.InsertShieldEvents(insertCtx, items); err != nil {
			w.droppedIns.Add(int64(len(items)))
			w.log.Warn("写入防护事件失败，已降级丢弃", zap.Int("events", len(items)), zap.Error(err))
			return
		}
		w.inserted.Add(int64(len(items)))
	}

	for {
		select {
		case event := <-w.queue:
			batch = append(batch, event)
			if len(batch) >= eventBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-w.stop:
			for {
				select {
				case event := <-w.queue:
					batch = append(batch, event)
				default:
					flush()
					return
				}
			}
		}
	}
}
