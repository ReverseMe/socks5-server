package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

var (
	listenAddr = flag.String("l", ":9494", "SOCKS5监听地址")
	logFile    = flag.String("log", "proxy.log", "日志文件路径")
	verbose    = flag.Bool("v", true, "详细日志输出")
)

// clearLogFile 清空日志文件
func clearLogFile(path string) error {
	file, err := os.OpenFile(path, os.O_TRUNC|os.O_WRONLY|os.O_CREATE, 0644)
	if err != nil {
		return err
	}
	return file.Close()
}

func main() {
	flag.Parse()

	// 清空日志文件
	if err := clearLogFile(*logFile); err != nil {
		log.Printf("清空日志文件失败: %v", err)
	}

	// 初始化日志
	logger, err := NewLogger(*logFile, *verbose)
	if err != nil {
		log.Fatalf("初始化日志失败: %v", err)
	}
	defer logger.Close()

	logger.Info("SOCKS5代理服务器启动中...")
	logger.Info("监听地址: %s", *listenAddr)

	// 创建SOCKS5服务器
	server := NewSOCKS5Server(*listenAddr, logger)

	// 启动服务器
	go func() {
		if err := server.Start(); err != nil {
			logger.Error("服务器启动失败: %v", err)
			os.Exit(1)
		}
	}()

	logger.Info("SOCKS5代理服务器已启动")

	// 等待中断信号
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Info("正在关闭服务器...")
	server.Stop()
	logger.Info("服务器已关闭")
}
