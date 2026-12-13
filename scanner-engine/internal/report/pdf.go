package report

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"skryx/scanner/models"
)

// ErrRendererUnavailable 表示本机没有可用于 HTML 转 PDF 的浏览器。
var ErrRendererUnavailable = errors.New("未找到可用的 HTML 转 PDF 渲染器")

// RenderPDF 使用本机 Edge/Chrome 无头模式把报告 HTML 渲染为 PDF。
// 不引入第三方 PDF 依赖，渲染器可通过 SKX_PDF_RENDERER 覆盖。
func RenderPDF(ctx context.Context, snapshot *models.ScanReport) ([]byte, error) {
	htmlBytes, err := HTML(snapshot)
	if err != nil {
		return nil, err
	}
	renderer, err := findRenderer()
	if err != nil {
		return nil, err
	}

	dir, err := os.MkdirTemp("", "skryx-report-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	htmlPath := filepath.Join(dir, "report.html")
	pdfPath := filepath.Join(dir, "report.pdf")
	profileDir := filepath.Join(dir, "profile")
	if err := os.WriteFile(htmlPath, htmlBytes, 0o600); err != nil {
		return nil, err
	}

	fileURL := (&url.URL{Scheme: "file", Path: "/" + filepath.ToSlash(htmlPath)}).String()
	args := []string{
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--user-data-dir=" + profileDir,
		"--no-pdf-header-footer",
		"--virtual-time-budget=2000",
		"--print-to-pdf=" + pdfPath,
		fileURL,
	}

	command := exec.CommandContext(ctx, renderer, args...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	command.Stdout = io.Discard
	runErr := command.Run()

	data, readErr := os.ReadFile(pdfPath)
	if readErr != nil || len(data) == 0 {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 600 {
			detail = detail[:600]
		}
		if runErr != nil {
			return nil, fmt.Errorf("PDF 渲染失败: %w %s", runErr, detail)
		}
		return nil, fmt.Errorf("PDF 渲染未生成文件: %s", detail)
	}
	return data, nil
}

func findRenderer() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("SKX_PDF_RENDERER")); custom != "" {
		if fileExists(custom) {
			return custom, nil
		}
		return "", fmt.Errorf("%w: SKX_PDF_RENDERER 路径不存在", ErrRendererUnavailable)
	}

	if runtime.GOOS == "windows" {
		candidates := []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		}
		for _, candidate := range candidates {
			if fileExists(candidate) {
				return candidate, nil
			}
		}
	}

	for _, name := range []string{"msedge", "chrome", "google-chrome", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			return path, nil
		}
	}
	return "", ErrRendererUnavailable
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
