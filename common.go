package socks4

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
)

var (
	errUserAuthFailed = errors.New("user authentication failed")
)

var (
	isSocks4a = []byte{0, 0, 0, 1}
	isNone    = []byte{0, 0, 0, 0}
)

const (
	socks4Version = 0x04
)

const (
	ConnectCommand Command = 0x01
	BindCommand    Command = 0x02
)

// Command is a SOCKS Command.
type Command byte

func (cmd Command) String() string {
	switch cmd {
	case ConnectCommand:
		return "socks connect"
	case BindCommand:
		return "socks bind"
	default:
		return "socks " + strconv.Itoa(int(cmd))
	}
}

const (
	grantedReply     reply = 0x5a
	rejectedReply    reply = 0x5b
	noIdentdReply    reply = 0x5c
	invalidUserReply reply = 0x5d
)

// reply is a SOCKS Command reply code.
type reply byte

func (code reply) String() string {
	switch code {
	case grantedReply:
		return "request granted"
	case rejectedReply:
		return "request rejected or failed"
	case noIdentdReply:
		return "request rejected because SOCKS server cannot connect to identd on the client"
	case invalidUserReply:
		return "request rejected because the client program and identd report different user-ids"
	default:
		return "unknown code: " + strconv.Itoa(int(code))
	}
}

// address is a SOCKS-specific address.
// Either Name or IP is used exclusively.
type address struct {
	Name string // fully-qualified domain name
	IP   net.IP
	Port int
}

func (a *address) Network() string { return "socks4" }

func (a *address) String() string {
	if a == nil {
		return "<nil>"
	}
	return a.Address()
}

// Address returns a string suitable to dial; prefer returning IP-based
// address, fallback to Name
func (a address) Address() string {
	port := strconv.Itoa(a.Port)
	if a.Name != "" {
		return net.JoinHostPort(a.Name, port)
	}
	return net.JoinHostPort(a.IP.String(), port)
}

// AddrAndUser is a SOCKS4 address with the userid.
type AddrAndUser struct {
	address
	Username string
}

func readBytes(r io.Reader) ([]byte, error) {
	buf := []byte{}
	var data [1]byte
	for {
		_, err := r.Read(data[:])
		if err != nil {
			return nil, err
		}
		if data[0] == 0 {
			return buf, nil
		}
		buf = append(buf, data[0])
	}
}

func readByte(r io.Reader) (byte, error) {
	var buf [1]byte
	_, err := r.Read(buf[:])
	if err != nil {
		return 0, err
	}
	return buf[0], nil
}

func readAddrAndUser(r io.Reader) (*AddrAndUser, error) {
	address := &AddrAndUser{}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	address.Port = int(binary.BigEndian.Uint16(port[:]))
	ip := make(net.IP, net.IPv4len)
	if _, err := io.ReadFull(r, ip); err != nil {
		return nil, err
	}
	socks4a := bytes.Equal(ip, isSocks4a)

	username, err := readBytes(r)
	if err != nil {
		return nil, err
	}
	address.Username = string(username)
	if socks4a {
		hostname, err := readBytes(r)
		if err != nil {
			return nil, err
		}
		address.Name = string(hostname)
	} else {
		address.IP = ip
	}
	return address, nil
}

func appendAddrAndUser(b []byte, addr *AddrAndUser) []byte {
	b = append(b, byte(addr.Port>>8), byte(addr.Port))

	ip := addr.IP.To4()
	socks4a := ip == nil && addr.Name != ""
	switch {
	case ip != nil:
		b = append(b, ip...)
	case socks4a:
		b = append(b, isSocks4a...)
	default:
		b = append(b, isNone...)
	}

	b = append(append(b, addr.Username...), 0)
	if socks4a {
		b = append(append(b, addr.Name...), 0)
	}
	return b
}

func readAddr(r io.Reader) (*address, error) {
	address := &address{}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return nil, err
	}
	address.Port = int(binary.BigEndian.Uint16(port[:]))
	addr := make(net.IP, net.IPv4len)
	if _, err := io.ReadFull(r, addr); err != nil {
		return nil, err
	}
	address.IP = addr
	return address, nil
}

func appendAddr(b []byte, addr *address) []byte {
	if addr == nil {
		addr = &address{}
	}
	b = append(b, byte(addr.Port>>8), byte(addr.Port))
	if ip := addr.IP.To4(); ip != nil {
		return append(b, ip...)
	}
	return append(b, isNone...)
}

func appendAddrAndUserWithStr(b []byte, addr, username string) ([]byte, error) {
	host, port, err := splitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return appendAddrAndUser(b, &AddrAndUser{address: address{IP: ip, Port: port}, Username: username}), nil
	}
	return appendAddrAndUser(b, &AddrAndUser{address: address{Name: host, Port: port}, Username: username}), nil
}

func splitHostPort(address string) (string, int, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	portnum, err := strconv.Atoi(port)
	if err != nil {
		return "", 0, err
	}
	if 1 > portnum || portnum > 0xffff {
		return "", 0, errors.New("port number out of range " + port)
	}
	return host, portnum, nil
}

// isClosedConnError reports whether err is an error from use of a closed
// network connection.
func isClosedConnError(err error) bool {
	if err == nil {
		return false
	}

	str := err.Error()
	if strings.Contains(str, "use of closed network connection") {
		return true
	}

	if runtime.GOOS == "windows" {
		if oe, ok := err.(*net.OpError); ok && oe.Op == "read" {
			if se, ok := oe.Err.(*os.SyscallError); ok && se.Syscall == "wsarecv" {
				const WSAECONNABORTED = 10053
				const WSAECONNRESET = 10054
				if n := errno(se.Err); n == WSAECONNRESET || n == WSAECONNABORTED {
					return true
				}
			}
		}
	}
	return false
}

func errno(v error) uintptr {
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Uintptr {
		return uintptr(rv.Uint())
	}
	return 0
}

// errTunnelDone is used to stop the tunnel without waiting for the other direction.
var errTunnelDone = errors.New("tunnel done")

type closeWriter interface {
	CloseWrite() error
}

// tunnel create tunnels for two io.ReadWriteCloser.
// When one of them is done with sending, the other one is notified by
// shutting down the writing side of it if that is supported, and the
// data in the other direction is still relayed until that is done too.
//
// Each direction takes a buffer of its own from pool and returns it once it
// is done with it, which may be after tunnel returned: that does not wait for
// a direction whose connection it closed.
func tunnel(ctx context.Context, c1, c2 io.ReadWriteCloser, pool BytesPool) error {
	errCh := make(chan error, 2)
	go func() {
		errCh <- relay(c1, c2, pool)
	}()
	go func() {
		errCh <- relay(c2, c1, pool)
	}()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	for i := 0; i != 2; i++ {
		select {
		case err := <-errCh:
			if err == errTunnelDone {
				return nil
			}
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func relay(dst io.Writer, src io.Reader, pool BytesPool) error {
	buf := getBytes(pool)
	_, err := io.CopyBuffer(dst, src, buf)
	putBytes(pool, buf)
	if err != nil {
		return err
	}
	if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
		return nil
	}
	return errTunnelDone
}

// BytesPool is an interface for getting and returning temporary
// bytes for use by io.CopyBuffer.
type BytesPool interface {
	Get() []byte
	Put([]byte)
}

func getBytes(p BytesPool) []byte {
	if p != nil {
		return p.Get()
	}
	return make([]byte, 32*1024)
}

func putBytes(p BytesPool, d []byte) {
	if p != nil {
		p.Put(d)
	}
}
