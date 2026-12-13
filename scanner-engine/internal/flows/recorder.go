package flows

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"skryx/scanner/internal/store"
	"skryx/scanner/models"
)

const (
	queueSize     = 4096
	batchSize     = 50
	flushInterval = 750 * time.Millisecond
	pruneEvery    = 10

	// Retention 代理流量保留条数，超出后按时间从旧到新清理。
	Retention = 2000
)

// Recorder 将代理流量异步批量写入 PostgreSQL，避免阻塞代理转发。
type Recorder struct {
	store    *store.Store
	log      *zap.Logger
	ch       chan *models.ProxyFlow
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	dropped  atomic.Int64
}

func NewRecorder(st *store.Store, log *zap.Logger) *Recorder {
	return &Recorder{
		store:  st,
		log:    log,
		ch:     make(chan *models.ProxyFlow, queueSize),
		stopCh: make(chan struct{}),
	}
}

func (r *Recorder) Start() {
	r.wg.Add(1)
	go r.loop()
}

// Enqueue 非阻塞入队；队列满时丢弃并记录告警，保证代理转发不被数据库拖慢。
func (r *Recorder) Enqueue(flow *models.ProxyFlow) {
	if flow == nil {
		return
	}
	select {
	case r.ch <- flow:
	default:
		dropped := r.dropped.Add(1)
		if dropped%100 == 1 {
			r.log.Warn("代理流量队列已满，丢弃记录", zap.Int64("dropped", dropped))
		}
	}
}

func (r *Recorder) loop() {
	defer r.wg.Done()

	batch := make([]*models.ProxyFlow, 0, batchSize)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	flushes := 0
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := r.store.InsertProxyFlows(ctx, batch); err != nil {
			r.log.Warn("写入代理流量失败", zap.Int("count", len(batch)), zap.Error(err))
		}
		cancel()
		batch = batch[:0]

		flushes++
		if flushes%pruneEvery == 0 {
			pruneCtx, pruneCancel := context.WithTimeout(context.Background(), 10*time.Second)
			if _, err := r.store.PruneProxyFlows(pruneCtx, Retention); err != nil {
				r.log.Warn("清理代理流量失败", zap.Error(err))
			}
			pruneCancel()
		}
	}

	for {
		select {
		case flow := <-r.ch:
			batch = append(batch, flow)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-r.stopCh:
			for {
				select {
				case flow := <-r.ch:
					batch = append(batch, flow)
				default:
					flush()
					return
				}
			}
		}
	}
}

// Stop 停止接收新流量并尽量写完队列。
func (r *Recorder) Stop(ctx context.Context) {
	r.stopOnce.Do(func() { close(r.stopCh) })
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		r.log.Warn("代理流量写入未在超时内完成")
	}
}
