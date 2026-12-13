package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/google/martian/v3"
	"github.com/google/martian/v3/mitm"
	"go.uber.org/zap"
)

// Server 基于 martian 的被动代理，记录经过的请求与响应流量。
type Server struct {
	proxy    *martian.Proxy
	listener net.Listener
	log      *zap.Logger
}

// Start 启动被动代理。提供可用 CA 时启用 HTTPS MITM，否则仅记录 HTTP 与 CONNECT 隧道。
func Start(host string, port int, caCert, caKey string, log *zap.Logger, sink FlowSink) (*Server, error) {
	p := martian.NewProxy()
	p.SetTimeout(30 * time.Second)

	mitmConfig := loadMITMConfig(caCert, caKey, log)
	if mitmConfig != nil {
		p.SetMITM(mitmConfig)
		log.Info("被动代理已启用 HTTPS MITM", zap.String("ca", caCert))
	} else {
		log.Info("被动代理未启用 HTTPS MITM，HTTPS 仅记录 CONNECT 隧道", zap.String("ca", caCert))
	}

	tracker := newFlowTracker(sink, log, mitmConfig == nil)
	p.SetRequestModifier(tracker)
	p.SetResponseModifier(tracker)

	address := net.JoinHostPort(host, strconv.Itoa(port))
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}

	go func() {
		if err := p.Serve(listener); err != nil {
			log.Warn("被动代理已退出", zap.Error(err))
		}
	}()

	log.Info("被动代理已启动", zap.String("addr", address), zap.Int("port", port))
	return &Server{proxy: p, listener: listener, log: log}, nil
}

// loadMITMConfig 从 PEM CA 证书与私钥加载 MITM 配置；文件缺失或无效时返回 nil。
func loadMITMConfig(caCert, caKey string, log *zap.Logger) *mitm.Config {
	if caCert == "" || caKey == "" {
		return nil
	}
	if _, err := os.Stat(caCert); err != nil {
		return nil
	}
	if _, err := os.Stat(caKey); err != nil {
		log.Warn("代理 CA 私钥不存在，HTTPS 仅隧道", zap.String("key", caKey))
		return nil
	}

	pair, err := tls.LoadX509KeyPair(caCert, caKey)
	if err != nil {
		log.Warn("加载代理 CA 失败，HTTPS 仅隧道", zap.Error(err))
		return nil
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		log.Warn("解析代理 CA 证书失败，HTTPS 仅隧道", zap.Error(err))
		return nil
	}
	config, err := mitm.NewConfig(cert, pair.PrivateKey)
	if err != nil {
		log.Warn("初始化代理 MITM 失败，HTTPS 仅隧道", zap.Error(err))
		return nil
	}
	config.SetValidity(30 * 24 * time.Hour)
	return config
}

func (s *Server) Close() {
	s.proxy.Close()
	_ = s.listener.Close()
}
