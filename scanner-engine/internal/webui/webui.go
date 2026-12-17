// Package webui 内嵌管理控制台静态产物，使生产环境不再依赖 Node 运行时。
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed dist
var content embed.FS

// Handler 返回带 SPA 回退与缓存策略的静态文件处理器。
func Handler() (http.Handler, error) {
	root, err := fs.Sub(content, "dist")
	if err != nil {
		return nil, err
	}
	files := http.FileServer(http.FS(root))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		clean := path.Clean("/" + r.URL.Path)
		if clean != "/" {
			if info, statErr := fs.Stat(root, strings.TrimPrefix(clean, "/")); statErr == nil && !info.IsDir() {
				if strings.HasPrefix(clean, "/assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		// SPA 路由回退到 index.html；API 路径由上层返回 404。
		r.URL.Path = "/"
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}), nil
}
