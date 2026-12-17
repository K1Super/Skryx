package verify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// OASTVerifier 通过带外回连验证 SSRF 与命令执行：目标必须主动访问唯一子域名。
type OASTVerifier struct {
	factory ClientFactory
	issuer  OASTIssuer
	class   string
	wait    time.Duration
}

func NewSSRFVerifier(factory ClientFactory, issuer OASTIssuer) *OASTVerifier {
	return &OASTVerifier{factory: factory, issuer: issuer, class: ClassSSRF, wait: 8 * time.Second}
}

func NewRCEVerifier(factory ClientFactory, issuer OASTIssuer) *OASTVerifier {
	return &OASTVerifier{factory: factory, issuer: issuer, class: ClassRCE, wait: 8 * time.Second}
}

func (v *OASTVerifier) Class() string { return v.class }

func (v *OASTVerifier) Verify(ctx context.Context, target *Target) (Outcome, error) {
	if v.issuer == nil {
		return Outcome{}, ErrUnsupported
	}
	if target.URL == "" || target.Parameter == "" {
		return Outcome{}, ErrInvalidTarget
	}
	if target.Method != "" && !strings.EqualFold(target.Method, "GET") {
		return Outcome{Status: "inconclusive", Summary: "带外验证当前仅支持 GET 参数"}, nil
	}

	token, err := v.issuer.Issue(ctx, target.ID, target.AuthzID)
	if err != nil {
		return Outcome{}, err
	}
	payload := v.payload(token.Host, target.Payload)
	injectedURL, err := BuildTargetURL(target.URL, target.Parameter, payload)
	if err != nil {
		return Outcome{}, err
	}

	client, release, err := v.factory.NewClient(ctx, target.TaskID, target.AuthzID)
	if err != nil {
		return Outcome{}, err
	}
	if release != nil {
		defer release()
	}
	since := time.Now().Add(-2 * time.Second)
	requestProbe := probe(ctx, client, "GET", injectedURL)

	interaction, found, err := v.issuer.Wait(ctx, token.Token, since, v.wait)
	if err != nil {
		return Outcome{}, err
	}
	evidence := map[string]interface{}{
		"class":     v.class,
		"parameter": target.Parameter,
		"payload":   payload,
		"token":     token.Token,
		"host":      token.Host,
		"request":   requestProbe,
		"wait_ms":   v.wait.Milliseconds(),
	}
	if found && interaction != nil {
		evidence["interaction"] = map[string]interface{}{
			"protocol":    interaction.Protocol,
			"remote_addr": interaction.RemoteAddr,
			"query_name":  interaction.QueryName,
			"path":        interaction.Path,
			"received_at": interaction.ReceivedAt,
		}
		evidence["conclusion"] = "callback_received"
		return Outcome{
			Status:  "verified",
			Summary: fmt.Sprintf("收到带外回连（%s，来自 %s）", interaction.Protocol, interaction.RemoteAddr),
			Detail:  evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
		}, nil
	}

	evidence["conclusion"] = "no_callback"
	return Outcome{
		Status:  "failed",
		Summary: fmt.Sprintf("未在 %s 内收到带外回连", v.wait),
		Detail:  evidence, Evidence: evidenceJSON(evidence), MediaType: "application/json",
	}, nil
}

// payload 优先使用扫描器给出的带 {{host}} 占位符的 payload，否则使用内置最小 payload。
func (v *OASTVerifier) payload(host, template string) string {
	if strings.Contains(template, "{{host}}") {
		return strings.ReplaceAll(template, "{{host}}", host)
	}
	switch v.class {
	case ClassSSRF:
		return "http://" + host + "/skryx-oast"
	case ClassRCE:
		return "; nslookup " + host + " ;"
	default:
		return host
	}
}
