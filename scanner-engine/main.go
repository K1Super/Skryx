package main

import (
	"os"

	"skryx/scanner/internal/cli"
)

// main 保留模块根入口，实际命令分发在 internal/cli。
// 构建脚本统一构建 cmd/skryx，根入口仅用于兼容 go run .
func main() {
	os.Exit(cli.Run(os.Args))
}
