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
	gameConns sync.Map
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

	conn.SetDeadline(time.Now().Add(30 * time.Second))

	if err := s.handleHandshake(conn); err != nil {
		s.logger.Error("[%s] 握手失败: %v", clientAddr, err)
		return
	}

	targetConn, err := s.handleRequest(conn)
	if err != nil {
		s.logger.Error("[%s] 请求处理失败: %v", clientAddr, err)
		return
	}
	if targetConn == nil {
		return
	}
	defer targetConn.Close()

	conn.SetDeadline(time.Time{})

	targetAddr := targetConn.RemoteAddr().String()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		s.transfer(conn, targetConn, clientAddr, targetAddr, "->")
	}()

	go func() {
		defer wg.Done()
		s.transfer(targetConn, conn, clientAddr, targetAddr, "<-")
	}()

	wg.Wait()
}

// handleHandshake 处理SOCKS5握手
func (s *SOCKS5Server) handleHandshake(conn net.Conn) error {
	reader := bufio.NewReader(conn)

	buf := make([]byte, 2)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return fmt.Errorf("读取握手头部失败: %w", err)
	}

	version := buf[0]
	numMethods := buf[1]

	if version != socks5Version {
		return fmt.Errorf("不支持的版本: %d", version)
	}

	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(reader, methods); err != nil {
		return fmt.Errorf("读取认证方法失败: %w", err)
	}

	selectedMethod := authNoAccept
	for _, method := range methods {
		if method == authNone {
			selectedMethod = authNone
			break
		}
	}

	if selectedMethod == authNoAccept {
		conn.Write([]byte{socks5Version, authNoAccept})
		return fmt.Errorf("没有可接受的认证方法")
	}

	if _, err := conn.Write([]byte{socks5Version, byte(selectedMethod)}); err != nil {
		return fmt.Errorf("发送认证方法失败: %w", err)
	}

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
	atyp := buf[3]

	if version != socks5Version {
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("不支持的版本: %d", version)
	}

	var targetAddr string
	switch atyp {
	case addrIPv4:
		ipv4 := make([]byte, 4)
		if _, err := io.ReadFull(reader, ipv4); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取IPv4地址失败: %w", err)
		}
		targetAddr = net.IP(ipv4).String()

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

	case addrIPv6:
		ipv6 := make([]byte, 16)
		if _, err := io.ReadFull(reader, ipv6); err != nil {
			s.sendReply(conn, repGeneralFailure, nil)
			return nil, fmt.Errorf("读取IPv6地址失败: %w", err)
		}
		targetAddr = net.IP(ipv6).String()

	default:
		s.sendReply(conn, repAddrNotSupported, nil)
		return nil, fmt.Errorf("不支持的地址类型: %d", atyp)
	}

	var port uint16
	if err := binary.Read(reader, binary.BigEndian, &port); err != nil {
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("读取端口失败: %w", err)
	}
	portStr := strconv.Itoa(int(port))

	target := net.JoinHostPort(targetAddr, portStr)

	switch cmd {
	case cmdConnect:
		return s.handleConnect(conn, target, clientAddr)

	case cmdBind:
		s.sendReply(conn, repCmdNotSupported, nil)
		return nil, fmt.Errorf("BIND命令不支持")

	case cmdUDPAssociate:
		return s.handleUDPAssociate(conn, target, clientAddr)

	default:
		s.sendReply(conn, repCmdNotSupported, nil)
		return nil, fmt.Errorf("不支持的命令: %d", cmd)
	}
}

// handleConnect 处理CONNECT命令
func (s *SOCKS5Server) handleConnect(conn net.Conn, target, clientAddr string) (net.Conn, error) {
	targetConn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		s.logger.Error("[%s] 连接目标失败 %s: %v", clientAddr, target, err)
		if strings.Contains(err.Error(), "refused") {
			s.sendReply(conn, repConnectionRefused, nil)
		} else if strings.Contains(err.Error(), "network is unreachable") {
			s.sendReply(conn, repNetworkUnreachable, nil)
		} else {
			s.sendReply(conn, repHostUnreachable, nil)
		}
		return nil, err
	}

	localAddr := targetConn.LocalAddr().(*net.TCPAddr)
	if err := s.sendReply(conn, repSuccess, localAddr); err != nil {
		s.logger.Error("[%s] 发送响应失败: %v", clientAddr, err)
		targetConn.Close()
		return nil, err
	}

	return targetConn, nil
}

// handleUDPAssociate 处理UDP ASSOCIATE命令
func (s *SOCKS5Server) handleUDPAssociate(conn net.Conn, target, clientAddr string) (net.Conn, error) {
	udpListener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		s.logger.Error("[%s] 创建UDP监听器失败: %v", clientAddr, err)
		s.sendReply(conn, repGeneralFailure, nil)
		return nil, fmt.Errorf("创建UDP监听器失败: %w", err)
	}
	defer udpListener.Close()

	udpAddr := udpListener.LocalAddr().(*net.UDPAddr)
	tcpAddr := &net.TCPAddr{IP: udpAddr.IP, Port: udpAddr.Port}
	if err := s.sendReply(conn, repSuccess, tcpAddr); err != nil {
		s.logger.Error("[%s] 发送UDP ASSOCIATE响应失败: %v", clientAddr, err)
		return nil, err
	}

	go s.handleUDPForwarding(udpListener, clientAddr)

	return nil, nil
}

// handleUDPForwarding 处理UDP数据转发
func (s *SOCKS5Server) handleUDPForwarding(listener *net.UDPConn, clientAddr string) {
	buf := make([]byte, 65535)
	for {
		n, _, err := listener.ReadFromUDP(buf)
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

		_, err = listener.WriteToUDP(data, targetUDPAddr)
		if err != nil {
			s.logger.Error("[%s] 发送UDP数据失败: %v", clientAddr, err)
			continue
		}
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

const (
	gameHeaderLen = 4  // 头部长度
	gameLenLen    = 4  // Payload长度字段长度
	gameMinPacketLen = gameHeaderLen + gameLenLen // 最小包长度
)

// transfer 转发数据并分析（处理粘包）
func (s *SOCKS5Server) transfer(src, dst net.Conn, clientAddr, targetAddr, direction string) {
	buf := make([]byte, 128*1024) // 128KB缓冲区
	connKey := clientAddr + "<->" + targetAddr
	
	// 缓冲区用于累积数据处理粘包（仅用于游戏链接）
	var buffer []byte
	isGame := false

	for {
		n, err := src.Read(buf)
		if n > 0 {
			data := buf[:n]
			
			// 检查是否是游戏链接
			if !isGame {
				_, exists := s.gameConns.Load(connKey)
				if exists {
					isGame = true
				} else if len(data) >= 4 && data[0] == 0x01 && data[1] == 0x48 && data[2] == 0x01 && data[3] == 0x00 {
					s.logger.Info("[%s] 检测到游戏通信链接: %s", clientAddr, connKey)
					s.gameConns.Store(connKey, true)
					isGame = true
				}
			}

			if isGame {
				// 客户端发送到服务器（->）：需要粘包处理
				if direction == "->" {
					buffer = append(buffer, data...)

					for len(buffer) >= gameMinPacketLen {
						payloadLen := int(binary.LittleEndian.Uint32(buffer[gameHeaderLen : gameHeaderLen+gameLenLen]))
						totalLen := gameHeaderLen + gameLenLen + payloadLen

						if len(buffer) >= totalLen {
							packet := buffer[:totalLen]
							buffer = buffer[totalLen:]

							s.logger.GameLog("", "[%s] [SEND] %s -> %s", time.Now().Format("15:04:05.000"), src.RemoteAddr().String(), dst.RemoteAddr().String())
							hexDump := formatHexDump(packet)
							for _, line := range hexDump {
								s.logger.GameLog("", "%s", line)
							}

							if _, writeErr := dst.Write(packet); writeErr != nil {
								s.logger.Error("[%s] 写入数据失败: %v", clientAddr, writeErr)
								return
							}
						} else {
							break
						}
					}
				} else {
					// 服务器回包（<-）：也需要粘包处理
					buffer = append(buffer, data...)

					for len(buffer) >= gameMinPacketLen {
						payloadLen := int(binary.LittleEndian.Uint32(buffer[gameHeaderLen : gameHeaderLen+gameLenLen]))
						totalLen := gameHeaderLen + gameLenLen + payloadLen

						if len(buffer) >= totalLen {
							packet := buffer[:totalLen]
							buffer = buffer[totalLen:]

							s.logger.GameLog("", "[%s] [RECV] %s <- %s", time.Now().Format("15:04:05.000"), src.RemoteAddr().String(), dst.RemoteAddr().String())
							hexDump := formatHexDump(packet)
							for _, line := range hexDump {
								s.logger.GameLog("", "%s", line)
							}

							if _, writeErr := dst.Write(packet); writeErr != nil {
								s.logger.Error("[%s] 写入数据失败: %v", clientAddr, writeErr)
								return
							}
						} else {
							break
						}
					}
				}
			} else {
				// 非游戏链接：直接转发，不缓冲
				if _, writeErr := dst.Write(data); writeErr != nil {
					s.logger.Error("[%s] 写入数据失败: %v", clientAddr, writeErr)
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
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

// formatHexDump 生成原始的十六进制和ASCII输出
func formatHexDump(data []byte) []string {
	var lines []string

	// 生成HEX行（所有数据在一行）
	hexStr := ""
	for i, b := range data {
		if i > 0 {
			hexStr += " "
		}
		hexStr += fmt.Sprintf("%02x", b)
	}
	lines = append(lines, hexStr)

	// 生成ASCII行（所有数据在一行）
	asciiStr := ""
	for _, b := range data {
		if b >= 32 && b < 127 {
			asciiStr += string(b)
		} else {
			asciiStr += "."
		}
	}
	lines = append(lines, asciiStr)

	return lines
}
