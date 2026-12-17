//go:build !windows && !linux

package service

import (
	"context"
	"fmt"
	"runtime"
)

// Name 在未支持的平台直接报错。
func Name(mode string) (string, error) {
	if _, err := ParseMode(mode); err != nil {
		return "", err
	}
	return "", fmt.Errorf("当前平台 %s 不支持服务托管，请使用进程管理器", runtime.GOOS)
}

// Run 在不支持的平台返回错误。
func Run(string, func(context.Context) int) error {
	return fmt.Errorf("当前平台 %s 不支持服务托管", runtime.GOOS)
}

// Install 在不支持的平台返回错误。
func Install(string) error {
	return fmt.Errorf("当前平台 %s 不支持服务托管", runtime.GOOS)
}

// Uninstall 在不支持的平台返回错误。
func Uninstall(string) error {
	return fmt.Errorf("当前平台 %s 不支持服务托管", runtime.GOOS)
}

// Status 在不支持的平台返回错误。
func Status(string) (string, error) {
	return "", fmt.Errorf("当前平台 %s 不支持服务托管", runtime.GOOS)
}
