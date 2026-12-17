// Package events 把数据库变更通知扇出为 SSE 事件。
// 事件源是 PostgreSQL LISTEN/NOTIFY：多进程一致，不依赖应用内轮询。
package events

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
)

// ChannelPrefix 是迁移脚本中 RULE 使用的通知通道前缀，通道后缀即表名。
const ChannelPrefix = "skryx_"

// Channels 是需要监听的全部变更通道，与迁移脚本中的 RULE 保持一致。
var Channels = []string{
	ChannelPrefix + "scan_tasks",
	ChannelPrefix + "scan_results",
	ChannelPrefix + "authorizations",
	ChannelPrefix + "approvals",
	ChannelPrefix + "verifications",
	ChannelPrefix + "exploit_runs",
	ChannelPrefix + "oast_interactions",
}

const maxBuffer = 512

// Event 是下发给 SSE 客户端的变更事件，ID 单调递增并用于 Last-Event-ID 续传。
type Event struct {
	ID         uint64    `json:"id"`
	Type       string    `json:"type"`
	Table      string    `json:"table,omitempty"`
	Op         string    `json:"op,omitempty"`
	ResourceID string    `json:"resource_id,omitempty"`
	At         time.Time `json:"at"`
}

// Hub 保存最近事件并向订阅者扇出；慢订阅者丢弃事件，由前端轮询兜底。
type Hub struct {
	mu      sync.RWMutex
	seq     uint64
	buffer  []Event
	subs    map[int]chan Event
	nextSub int
}

func NewHub() *Hub {
	return &Hub{subs: map[int]chan Event{}}
}

// Publish 分配事件 ID、写入环形缓冲并广播。
func (h *Hub) Publish(event Event) Event {
	h.mu.Lock()
	h.seq++
	event.ID = h.seq
	if event.At.IsZero() {
		event.At = time.Now().UTC()
	}
	if event.Type == "" {
		event.Type = "change"
	}
	h.buffer = append(h.buffer, event)
	if len(h.buffer) > maxBuffer {
		h.buffer = h.buffer[len(h.buffer)-maxBuffer:]
	}
	subscribers := make([]chan Event, 0, len(h.subs))
	for _, channel := range h.subs {
		subscribers = append(subscribers, channel)
	}
	h.mu.Unlock()

	for _, channel := range subscribers {
		select {
		case channel <- event:
		default:
		}
	}
	return event
}

// Subscribe 返回先补齐 lastID 之后缓冲事件、再持续接收新事件的通道。
// cancel 可重复调用；关闭后 Hub 不会再向该通道发送。
func (h *Hub) Subscribe(lastID uint64) (<-chan Event, func()) {
	// 通道容量覆盖完整回放缓冲，避免订阅瞬间丢失 Last-Event-ID 之后的历史事件。
	channel := make(chan Event, maxBuffer+64)
	h.mu.Lock()
	h.nextSub++
	subID := h.nextSub
	h.subs[subID] = channel
	backlog := make([]Event, 0, len(h.buffer))
	for _, event := range h.buffer {
		if event.ID > lastID {
			backlog = append(backlog, event)
		}
	}
	h.mu.Unlock()

	for _, event := range backlog {
		select {
		case channel <- event:
		default:
		}
	}

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if existing, ok := h.subs[subID]; ok {
				delete(h.subs, subID)
				close(existing)
			}
			h.mu.Unlock()
		})
	}
	return channel, cancel
}

// Listener 维护单独的 LISTEN 连接，断线后按退避重连。
type Listener struct {
	dsn  string
	hub  *Hub
	log  *zap.Logger
	done chan struct{}
	stop context.CancelFunc
}

func NewListener(dsn string, hub *Hub, log *zap.Logger) *Listener {
	if log == nil {
		log = zap.NewNop()
	}
	return &Listener{dsn: dsn, hub: hub, log: log, done: make(chan struct{})}
}

// Start 在后台运行监听循环；ctx 取消或 Close 调用后退出。
func (l *Listener) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	l.stop = cancel
	go l.loop(runCtx)
}

func (l *Listener) Close() {
	if l.stop != nil {
		l.stop()
	}
	<-l.done
}

func (l *Listener) loop(ctx context.Context) {
	defer close(l.done)
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := l.listen(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			l.log.Warn("实时事件监听中断，准备重连", zap.Error(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (l *Listener) listen(ctx context.Context) error {
	connection, err := pgx.Connect(ctx, l.dsn)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = connection.Close(closeCtx)
	}()

	for _, channel := range Channels {
		if _, err := connection.Exec(ctx, "LISTEN "+channel); err != nil {
			return err
		}
	}
	l.log.Info("实时事件监听已启动", zap.Int("channels", len(Channels)))

	for {
		notification, err := connection.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		event, ok := ParseNotification(notification.Channel, notification.Payload)
		if !ok {
			l.log.Warn("忽略无法解析的数据库通知")
			continue
		}
		l.hub.Publish(event)
	}
}

// ParseNotification 把静态通道名转换为表级变更事件；非本系统通道返回 false。
func ParseNotification(channel, _ string) (Event, bool) {
	table := strings.TrimPrefix(channel, ChannelPrefix)
	if table == channel || table == "" {
		return Event{}, false
	}
	return Event{
		Type:  "change",
		Table: table,
		Op:    "change",
		At:    time.Now().UTC(),
	}, true
}
