package main

import (
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// Logger 日志记录器
type Logger struct {
	file    *os.File
	logger  *log.Logger
	verbose bool
	mutex   sync.Mutex
}

// NewLogger 创建新的日志记录器
func NewLogger(filename string, verbose bool) (*Logger, error) {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return nil, fmt.Errorf("打开日志文件失败: %w", err)
	}

	return &Logger{
		file:    file,
		logger:  log.New(file, "", log.LstdFlags),
		verbose: verbose,
	}, nil
}

// Close 关闭日志文件
func (l *Logger) Close() error {
	return l.file.Close()
}

// log 内部日志记录方法
func (l *Logger) log(level, format string, args ...interface{}) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	message := fmt.Sprintf(format, args...)

	// 写入文件
	l.logger.Printf("[%s] %s: %s", level, timestamp, message)

	// 如果启用详细输出，同时输出到控制台
	if l.verbose || level == "ERROR" || level == "ANALYZE" {
		fmt.Printf("[%s] %s: %s\n", level, timestamp, message)
	}
}

// Info 信息级别日志
func (l *Logger) Info(format string, args ...interface{}) {
	l.log("INFO", format, args...)
}

// Error 错误级别日志
func (l *Logger) Error(format string, args ...interface{}) {
	l.log("ERROR", format, args...)
}

// Debug 调试级别日志
func (l *Logger) Debug(format string, args ...interface{}) {
	if l.verbose {
		l.log("DEBUG", format, args...)
	}
}

// Analyze 分析日志（重要特征记录）
func (l *Logger) Analyze(format string, args ...interface{}) {
	l.log("ANALYZE", format, args...)
}

// GameLog 游戏数据日志（带颜色）
func (l *Logger) GameLog(colorCode, format string, args ...interface{}) {
	l.mutex.Lock()
	defer l.mutex.Unlock()

	message := fmt.Sprintf(format, args...)

	// 写入文件时不包含ANSI转义码
	l.logger.Printf("%s", message)

	// 输出到控制台时才添加颜色
	if l.verbose {
		fmt.Printf("%s%s\033[0m\n", colorCode, message)
	}
}
