package oast

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"
)

// DNSCollector 只应答配置区域的 A/TXT 查询，不做递归，未知令牌统一 REFUSED。
type DNSCollector struct {
	service *Service
	addr    string
	log     *zap.Logger
	udp     *dns.Server
	tcp     *dns.Server
}

func NewDNSCollector(service *Service, addr string, log *zap.Logger) *DNSCollector {
	if log == nil {
		log = zap.NewNop()
	}
	return &DNSCollector{service: service, addr: addr, log: log}
}

// Start 先显式绑定 UDP/TCP，端口冲突时立即返回错误而不是静默失败。
func (c *DNSCollector) Start() error {
	packetConn, err := net.ListenPacket("udp", c.addr)
	if err != nil {
		return fmt.Errorf("绑定 OAST DNS/UDP 失败: %w", err)
	}
	c.udp = &dns.Server{
		PacketConn: packetConn,
		Handler:    dns.HandlerFunc(c.handle),
		UDPSize:    1232,
	}
	go func() {
		if err := c.udp.ActivateAndServe(); err != nil {
			c.log.Warn("OAST DNS/UDP 收集器退出", zap.Error(err))
		}
	}()

	listener, err := net.Listen("tcp", c.addr)
	if err != nil {
		_ = c.udp.Shutdown()
		return fmt.Errorf("绑定 OAST DNS/TCP 失败: %w", err)
	}
	c.tcp = &dns.Server{Listener: listener, Handler: dns.HandlerFunc(c.handle)}
	go func() {
		if err := c.tcp.ActivateAndServe(); err != nil {
			c.log.Warn("OAST DNS/TCP 收集器退出", zap.Error(err))
		}
	}()
	return nil
}

func (c *DNSCollector) Close() {
	if c.udp != nil {
		_ = c.udp.Shutdown()
	}
	if c.tcp != nil {
		_ = c.tcp.Shutdown()
	}
}

func (c *DNSCollector) handle(w dns.ResponseWriter, req *dns.Msg) {
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.Authoritative = true
	reply.RecursionAvailable = false

	if len(req.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(reply)
		return
	}
	question := req.Question[0]
	name := strings.ToLower(strings.TrimSuffix(question.Name, "."))
	// 区域外的查询与非法令牌一律拒绝，避免成为开放解析器或放大源。
	if question.Qclass != dns.ClassINET || !strings.HasSuffix(name, "."+c.service.Domain()) {
		reply.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(reply)
		return
	}

	qtype := dns.TypeToString[question.Qtype]
	if qtype == "" {
		qtype = fmt.Sprintf("TYPE%d", question.Qtype)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	remote := ""
	if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
		remote = addr.IP.String()
	} else if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok && addr != nil {
		remote = addr.IP.String()
	}
	if _, ok := c.service.HandleDNS(ctx, name, qtype, remote); !ok {
		reply.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(reply)
		return
	}

	switch question.Qtype {
	case dns.TypeA:
		ip := c.service.AnswerIP()
		if ipv4 := ip.As4(); ipv4 != [4]byte{} {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IP(ipv4[:]),
			})
		}
	case dns.TypeTXT:
		reply.Answer = append(reply.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{"skryx-oast"},
		})
	}
	reply.Truncate(dns.MinMsgSize)
	_ = w.WriteMsg(reply)
}
