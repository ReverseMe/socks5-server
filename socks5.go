package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version = 0x05

	// 认证方法
	authNone     = 0x00
	authPassword = 0x02
	authNoAccept = 0xFF

	// 命令类型
	cmdConnect      = 0x01
	cmdBind         = 0x02
	cmdUDPAssociate = 0x03

	// 地址类型
	addrIPv4   = 0x01
	addrDomain = 0x03
	addrIPv6   = 0x04

	// 回复码
	repSuccess            = 0x00
	repGeneralFailure     = 0x01
	repConnectionDenied   = 0x02
	repNetworkUnreachable = 0x03
	repHostUnreachable    = 0x04
	repConnectionRefused  = 0x05
	repTTLExpired         = 0x06
	repCmdNotSupported    = 0x07
	repAddrNotSupported   = 0x08
)

// SOCKS5Server SOCKS5服务器结构
type SOCKS5Server struct {
	addr     string
	listener net.Listener
	logger   *Logger
	wg       sync.WaitGroup
	quit     chan struct{}
}

// NewSOCKS5Server 创建新的SOCKS5服务器
func NewSOCKS5Server(addr string, logger *Logger) *SOCKS5Server {
	return &SOCKS5Server{
		addr:     addr,
		logger:   logger,
		quit:     make(chan struct{}),
	}
}

// Start 启动服务器
func (s *SOCKS5Server) Start() error {
	listener, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("监听失败: %w", err)
	}
	s.listener = listener

	for {
		select {
		case <-s.quit:
			return nil
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return nil
			default:
				s.logger.Error("接受连接失败: %v", err)
				continue
			}
		}

		s.wg.Add(1)
		go s.handleConnection(conn)
	}
}

// Stop 停止服务器
func (s *SOCKS5Server) Stop() {
	close(s.quit)
	if s.listener != nil {
		s.listener.Close()
	}
	s.wg.Wait()
}

// handleConnection 处理客户端连接
func (s *SOCKS5Server) handleConnection(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

	clientAddr := conn.RemoteAddr().String()
	s.logger.Info("新客户端连接: %s", clientAddr)

	// 设置超时
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// 握手阶段
	if err := s.handleHandshake(conn); err != nil {
		s.logger.Error("[%s] 握手失败: %v", clientAddr, err)
		return
	}

	// 请求阶段
	targetConn, err := s.handleRequest(conn)
	if err != nil {
		s.logger.Error("[%s] 请求处理失败: %v", clientAddr, err)
		return
	}
	if targetConn == nil {
		// UDP ASSOCIATE 或其他情况
		return
	}
	defer targetConn.Close()

	// 清除超时，开始转发
	conn.SetDeadline(time.Time{})

	s.logger.Info("[%s] 开始转发数据到 %s", clientAddr, targetConn.RemoteAddr())

	// 双向转发
	var wg sync.WaitGroup
	wg.Add(2)

	// 客户端 -> 目标服务器
	go func() {
		defer wg.Done()
		s.transfer(conn, targetConn, clientAddr, "->")
	}()

	// 目标服务器 -> 客户端
	go func() {
		defer wg.Done()
		s.transfer(targetConn, conn, clientAddr, "<-")
	}()

	wg.Wait()
	s.logger.Info("[%s] 连接关闭", clientAddr)
}

// handleHandshake 处理SOCKS5握手
func (s *SOCKS5Server) handleHandshake(conn net.Conn) error {
	reader := bufio.NewReader(conn)
	clientAddr := conn.RemoteAddr().String()

	// 读取版本和认证方法数量
	buf := make([]byte, 2)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return fmt.Errorf("读取握手头部失败: %w", err)
	}

	version := buf[0]
	numMethods := buf[1]

	s.logger.Debug("[%s] 收到握手请求: 版本=%d, 认证方法数量=%d", clientAddr, version, numMethods)

	if version != socks5Version {
		return fmt.Errorf("不支持的版本: %d", version)
	}

	// 读取认证方法列表
	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(reader, methods); err != nil {
		return fmt.Errorf("读取认证方法失败: %w", err)
	}

	s.logger.Debug("[%s] 认证方法列表: %v", clientAddr, methods)

	// 选择认证方法（这里选择无认证）
	selectedMethod := authNoAccept
	for _, method := range methods {
		if method == authNone {
			selectedMethod = authNone
			break
		}
	}

	s.logger.Debug("[%s] 选择的认证方法: %d", clientAddr, selectedMethod)

	if selectedMethod == authNoAccept {
		conn.Write([]byte{socks5Version, authNoAccept})
		return fmt.Errorf("没有可接受的认证方法")
	}

	// 发送选择的认证方法
	if _, err := conn.Write([]byte{socks5Version, byte(selectedMethod)}); err != nil {
		return fmt.Errorf("发送认证方法失败: %w", err)
	}

	s.logger.Debug("[%s] 握手完成，认证方法: %d", clientAddr, selectedMethod)
	return nil
}

// handleRequest 处理SOCKS5请求
func (s *SOCKS5Server) handleRequest(conn net.Conn) (net.Conn, error) {
	reader := bufio.NewReader(conn)
	clientAddr := conn.RemoteAddr().String()

	// 读取请求头部
	buf := make([]byte, 4)
	if _, err := io.ReadFull(reader, buf); err != nil {
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("读取请求头部失败: %w", err)
	}

	version := buf[0]
	cmd := buf[1]
	// rsv := buf[2]
	atyp := buf[3]

	s.logger.Debug("[%s] 收到请求: 版本=%d, 命令=%d, 地址类型=%d", clientAddr, version, cmd, atyp)

	if version != socks5Version {
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("不支持的版本: %d", version)
	}

	// 读取目标地址
	var targetAddr string
	switch atyp {
	case addrIPv4:
		ipv4 := make([]byte, 4)
		if _, err := io.ReadFull(reader, ipv4); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取IPv4地址失败: %w", err)
		}
		targetAddr = net.IP(ipv4).String()
		s.logger.Debug("[%s] 解析IPv4地址: %s", clientAddr, targetAddr)

	case addrDomain:
		var domainLen byte
		if err := binary.Read(reader, binary.BigEndian, &domainLen); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取域名长度失败: %w", err)
		}
		domain := make([]byte, domainLen)
		if _, err := io.ReadFull(reader, domain); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取域名失败: %w", err)
		}
		targetAddr = string(domain)
		s.logger.Debug("[%s] 解析域名: %s", clientAddr, targetAddr)

	case addrIPv6:
		ipv6 := make([]byte, 16)
		if _, err := io.ReadFull(reader, ipv6); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取IPv6地址失败: %w", err)
		}
		targetAddr = net.IP(ipv6).String()
		s.logger.Debug("[%s] 解析IPv6地址: %s", clientAddr, targetAddr)

	default:
		s.sendReply(conn, repAddrNotSupported, nil)
		return nil, fmt.Errorf("不支持的地址类型: %d", atyp)
	}

	// 读取端口
	var port uint16
	if err := binary.Read(reader, binary.BigEndian, &port); err != nil {
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("读取端口失败: %w", err)
	}
	portStr := strconv.Itoa(int(port))

	target := net.JoinHostPort(targetAddr, portStr)

	s.logger.Analyze("[%s] 请求连接: %s (cmd=%d)", clientAddr, target, cmd)

	switch cmd {
	case cmdConnect:
		s.logger.Debug("[%s] 处理CONNECT命令，目标: %s", clientAddr, target)
		return s.handleConnect(conn, target, clientAddr)

	case cmdBind:
		s.logger.Debug("[%s] 收到BIND命令，不支持", clientAddr)
		s.sendReply(conn, repCmdNotSupported, nil)
		return nil, fmt.Errorf("BIND命令不支持")

	case cmdUDPAssociate:
		s.logger.Debug("[%s] 处理UDP ASSOCIATE命令，目标: %s", clientAddr, target)
		return s.handleUDPAssociate(conn, target, clientAddr)

	default:
		s.logger.Debug("[%s] 收到不支持的命令: %d", clientAddr, cmd)
		s.sendReply(conn, repCmdNotSupported, nil)
		return nil, fmt.Errorf("不支持的命令: %d", cmd)
	}
}

// handleConnect 处理CONNECT命令
func (s *SOCKS5Server) handleConnect(conn net.Conn, target, clientAddr string) (net.Conn, error) {
	// 连接原始目标服务器（使用TCP）
	s.logger.Debug("[%s] 开始连接目标服务器: %s (使用TCP)", clientAddr, target)
	targetConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		s.logger.Error("[%s] 连接目标失败 %s: %v", clientAddr, target, err)
		if strings.Contains(err.Error(), "refused") {
			s.sendReply(conn, repConnectionRefused, nil)
			s.logger.Debug("[%s] 发送连接被拒绝响应", clientAddr)
		} else if strings.Contains(err.Error(), "network is unreachable") {
			s.sendReply(conn, repNetworkUnreachable, nil)
			s.logger.Debug("[%s] 发送网络不可达响应", clientAddr)
		} else {
			s.sendReply(conn, repHostUnreachable, nil)
			s.logger.Debug("[%s] 发送主机不可达响应", clientAddr)
		}
		return nil, err
	}

	s.logger.Debug("[%s] 成功连接到目标服务器: %s, 本地地址: %s", clientAddr, target, targetConn.LocalAddr())

	// 发送成功响应
	localAddr := targetConn.LocalAddr().(*net.TCPAddr)
	s.logger.Debug("[%s] 发送成功响应，本地地址: %s", clientAddr, localAddr)
	if err := s.sendReply(conn, repSuccess, localAddr); err != nil {
		s.logger.Error("[%s] 发送响应失败: %v", clientAddr, err)
		targetConn.Close()
		return nil, err
	}

	s.logger.Debug("[%s] 响应发送成功，准备开始数据转发", clientAddr)
	return targetConn, nil
}

// handleUDPAssociate 处理UDP ASSOCIATE命令
func (s *SOCKS5Server) handleUDPAssociate(conn net.Conn, target, clientAddr string) (net.Conn, error) {
	// 创建UDP监听器
	s.logger.Debug("[%s] 创建UDP监听器", clientAddr)
	udpListener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		s.logger.Error("[%s] 创建UDP监听器失败: %v", clientAddr, err)
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("创建UDP监听器失败: %w", err)
	}
	defer udpListener.Close()

	udpAddr := udpListener.LocalAddr().(*net.UDPAddr)
	s.logger.Debug("[%s] UDP监听器创建成功，地址: %s", clientAddr, udpAddr)

	// 发送成功响应
	tcpAddr := &net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port}
	s.logger.Debug("[%s] 发送UDP ASSOCIATE成功响应，地址: %s", clientAddr, tcpAddr)
	if err := s.sendReply(conn, repSuccess, tcpAddr); err != nil {
		s.logger.Error("[%s] 发送UDP ASSOCIATE响应失败: %v", clientAddr, err)
		return nil, err
	}

	// 启动UDP转发协程
	s.logger.Debug("[%s] 启动UDP转发协程", clientAddr)
	go s.handleUDPForwarding(udpListener, clientAddr)

	return nil, nil
}

// handleUDPForwarding 处理UDP数据转发
func (s *SOCKS5Server) handleUDPForwarding(listener *net.UDPConn, clientAddr string) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := listener.ReadFromUDP(buf)
		if err != nil {
			s.logger.Error("[%s] 读取UDP数据失败: %v", clientAddr, err)
			break
		}

		// 处理UDP数据包
		if n < 3 {
			continue
		}

		// SOCKS5 UDP 头部格式: RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT
		frag := buf[2]
		if frag != 0 {
			// 不支持分片
			continue
		}

		atyp := buf[3]
		var targetAddr string
		var port uint16
		offset := 4

		// 解析目标地址
		switch atyp {
		case addrIPv4:
			if n < offset+6 {
				continue
			}
			ipv4 := net.IP(buf[offset : offset+4])
			targetAddr = ipv4.String()
			offset += 4
		case addrDomain:
			if n < offset+2 {
				continue
			}
			domainLen := int(buf[offset])
			offset++
			if n < offset+domainLen+2 {
				continue
			}
			domain := string(buf[offset : offset+domainLen])
			targetAddr = domain
			offset += domainLen
		case addrIPv6:
			if n < offset+18 {
				continue
			}
			ipv6 := net.IP(buf[offset : offset+16])
			targetAddr = ipv6.String()
			offset += 16
		default:
			continue
		}

		// 解析端口
		if n < offset+2 {
			continue
		}
		port = binary.BigEndian.Uint16(buf[offset : offset+2])
		offset += 2

		// 提取数据
		data := buf[offset:n]

		// 连接目标UDP服务器
		targetUDPAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", targetAddr, port))
		if err != nil {
			s.logger.Error("[%s] 解析UDP地址失败: %v", clientAddr, err)
			continue
		}

		// 发送数据
		n, err = listener.WriteToUDP(data, targetUDPAddr)
		if err != nil {
			s.logger.Error("[%s] 发送UDP数据失败: %v", clientAddr, err)
			continue
		}

		s.logger.Debug("[%s] UDP数据转发: %s:%d -> %s:%d, 大小: %d bytes", 
			clientAddr, addr.IP, addr.Port, targetAddr, port, len(data))
	}
}

// sendReply 发送SOCKS5响应
func (s *SOCKS5Server) sendReply(conn net.Conn, rep byte, addr net.Addr) error {
	var resp []byte

	if addr == nil {
		resp = []byte{socks5Version, rep, 0x00, addrIPv4, 0, 0, 0, 0, 0, 0}
	} else {
		tcpAddr := addr.(*net.TCPAddr)
		ip := tcpAddr.IP.To4()
		if ip == nil {
			resp = []byte{socks5Version, rep, 0x00, addrIPv6}
			ip = tcpAddr.IP.To16()
			resp = append(resp, ip...)
		} else {
			resp = []byte{socks5Version, rep, 0x00, addrIPv4}
			resp = append(resp, ip...)
		}
		port := tcpAddr.Port
		resp = append(resp, byte(port>>8), byte(port&0xFF))
	}

	_, err := conn.Write(resp)
	return err
}

// transfer 转发数据并分析
func (s *SOCKS5Server) transfer(src, dst net.Conn, clientAddr, direction string) {
	buf := make([]byte, 32*1024)
	srcAddr := src.RemoteAddr().String()
	dstAddr := dst.RemoteAddr().String()

	s.logger.Debug("[%s] 开始数据转发: %s %s %s", clientAddr, srcAddr, direction, dstAddr)

	for {
		n, err := src.Read(buf)
		if n > 0 {
			s.logger.Debug("[%s] 读取到数据: 大小=%d bytes, 来源=%s", clientAddr, n, srcAddr)
			// 分析流量
			s.analyzeTraffic(buf[:n], clientAddr, direction, dstAddr)

			// 透明转发数据（不加密）
			s.logger.Debug("[%s] 转发数据: 大小=%d bytes, 目标=%s", clientAddr, n, dstAddr)
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
				s.logger.Error("[%s] 写入数据失败: %v", clientAddr, writeErr)
				return
			}
			s.logger.Debug("[%s] 数据转发成功: 大小=%d bytes", clientAddr, n)
		}
		if err != nil {
			if err != io.EOF {
				s.logger.Debug("[%s] 读取数据结束: %v", clientAddr, err)
			} else {
				s.logger.Debug("[%s] 连接正常关闭", clientAddr)
			}
			return
		}
	}
}



// analyzeTraffic 分析流量特征
func (s *SOCKS5Server) analyzeTraffic(data []byte, clientAddr, direction, target string) {
	if len(data) == 0 {
		return
	}

	// 检测TLS握手（包括客户端和服务器端）
	if isTLSHandshake(data) {
		sni := extractTLSHostname(data)
		s.logger.Analyze("[%s] %s TLS消息 -> %s, SNI: %s, 大小: %d bytes",
			clientAddr, direction, target, sni, len(data))
		return
	}

	// 检测HTTP请求
	if isHTTPRequest(data) {
		host := extractHTTPHost(data)
		s.logger.Analyze("[%s] %s HTTP请求 -> %s, Host: %s, 大小: %d bytes",
			clientAddr, direction, target, host, len(data))
		return
	}

	// 检测DNS查询（只对客户端发送的数据进行检测，且排除可能的TLS响应）
	if direction == "->" && isDNSQuery(data) && len(data) < 1000 {
		s.logger.Analyze("[%s] %s DNS查询 -> %s, 大小: %d bytes",
			clientAddr, direction, target, len(data))
		return
	}

	// 其他流量
	s.logger.Debug("[%s] %s 数据 -> %s, 大小: %d bytes, 内容: %s",
		clientAddr, direction, target, len(data), summarizeData(data))
}

// isHTTPRequest 检测是否为HTTP请求
func isHTTPRequest(data []byte) bool {
	methods := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "}
	for _, method := range methods {
		if len(data) >= len(method) && string(data[:len(method)]) == method {
			return true
		}
	}
	return false
}

// extractHTTPHost 从HTTP请求中提取Host
func extractHTTPHost(data []byte) string {
	content := string(data)
	lines := strings.Split(content, "\r\n")
	for _, line := range lines {
		if strings.HasPrefix(strings.ToUpper(line), "HOST: ") {
			return strings.TrimSpace(line[6:])
		}
	}
	return "unknown"
}

// isTLSHandshake 检测是否为TLS消息（包括客户端和服务器端）
func isTLSHandshake(data []byte) bool {
	return len(data) >= 5 && data[0] == 0x16
}

// extractTLSHostname 从TLS ClientHello中提取SNI
func extractTLSHostname(data []byte) string {
	if len(data) < 43 {
		return "unknown"
	}

	// 跳过TLS记录头(5) + 握手头(4) + 版本(2) + 随机数(32) = 43
	offset := 43

	// 跳过Session ID
	if len(data) <= offset {
		return "unknown"
	}
	sessionIDLen := int(data[offset])
	offset += 1 + sessionIDLen

	// 跳过Cipher Suites
	if len(data) < offset+2 {
		return "unknown"
	}
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2 + cipherSuitesLen

	// 跳过Compression Methods
	if len(data) <= offset {
		return "unknown"
	}
	compressionMethodsLen := int(data[offset])
	offset += 1 + compressionMethodsLen

	// 解析Extensions
	if len(data) < offset+2 {
		return "unknown"
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[offset:]))
	offset += 2
	end := offset + extensionsLen

	for offset < end && offset < len(data)-4 {
		extType := binary.BigEndian.Uint16(data[offset:])
		extLen := int(binary.BigEndian.Uint16(data[offset+2:]))
		offset += 4

		if extType == 0x0000 { // SNI Extension
			if offset+5 < len(data) {
				// 跳过SNI列表长度和SNI类型
				nameLen := int(binary.BigEndian.Uint16(data[offset+3:]))
				if offset+5+nameLen <= len(data) {
					return string(data[offset+5 : offset+5+nameLen])
				}
			}
		}
		offset += extLen
	}

	return "unknown"
}

// isDNSQuery 检测是否为DNS查询
func isDNSQuery(data []byte) bool {
	return len(data) >= 12 && data[2]&0x80 == 0
}

// summarizeData 总结数据内容
func summarizeData(data []byte) string {
	if len(data) > 100 {
		data = data[:100]
	}
	result := ""
	for _, b := range data {
		if b >= 32 && b < 127 {
			result += string(b)
		} else {
			result += "."
		}
	}
	return result
}
