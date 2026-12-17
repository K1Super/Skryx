package oast

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"go.uber.org/zap"
)

// HTTPCollector 接收 OAST 回连，只记录元数据与正文哈希，不代理任意流量。
type HTTPCollector struct {
	service  *Service
	addr     string
	log      *zap.Logger
	server   *http.Server
	listener net.Listener
}

func NewHTTPCollector(service *Service, addr string, log *zap.Logger) *HTTPCollector {
	if log == nil {
		log = zap.NewNop()
	}
	return &HTTPCollector{service: service, addr: addr, log: log}
}

func (c *HTTPCollector) Start() error {
	listener, err := net.Listen("tcp", c.addr)
	if err != nil {
		return err
	}
	c.listener = listener
	mux := http.NewServeMux()
	mux.HandleFunc("/", c.handle)
	c.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := c.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.log.Warn("OAST HTTP 收集器退出", zap.Error(err))
		}
	}()
	return nil
}

func (c *HTTPCollector) Close(ctx context.Context) error {
	if c.server == nil {
		return nil
	}
	return c.server.Shutdown(ctx)
}

func (c *HTTPCollector) handle(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if _, ok := c.service.HandleHTTP(ctx, r); !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
