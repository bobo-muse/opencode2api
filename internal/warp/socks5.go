package warp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// SOCKS5 UDP relay for the WireGuard outer socket (fork addition,
// 2026-12-27): when warp.socks5 is configured, each exit's tunnel packets
// leave through a SOCKS5 UDP ASSOCIATE relay, so Cloudflare sees the
// SOCKS proxy's source address and assigns an egress from that source's
// pool instead of the host's.

type socksRelay struct {
	control net.Conn
	udp     *net.UDPConn
	relay   netip.AddrPort
}

func dialSocksRelay(rawURL string) (*socksRelay, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "socks5" || u.Host == "" {
		return nil, fmt.Errorf("invalid warp socks5 URL %q", rawURL)
	}
	control, err := net.DialTimeout("tcp", u.Host, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 %s: %w", u.Host, err)
	}
	fail := func(err error) (*socksRelay, error) {
		control.Close()
		return nil, err
	}
	control.SetDeadline(time.Now().Add(15 * time.Second))
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	methods := []byte{0x00}
	if user != "" {
		methods = append(methods, 0x02)
	}
	if _, err := control.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(control, reply); err != nil {
		return fail(err)
	}
	if reply[0] != 0x05 || reply[1] == 0xFF {
		return fail(fmt.Errorf("socks5 %s: no acceptable auth method", u.Host))
	}
	if reply[1] == 0x02 {
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := control.Write(auth); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(control, reply); err != nil {
			return fail(err)
		}
		if reply[1] != 0x00 {
			return fail(fmt.Errorf("socks5 %s: auth rejected", u.Host))
		}
	}
	// UDP ASSOCIATE, client address unspecified.
	if _, err := control.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(control, head); err != nil {
		return fail(err)
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("socks5 %s: UDP ASSOCIATE refused (code %d)", u.Host, head[1]))
	}
	var relayIP netip.Addr
	switch head[3] {
	case 0x01:
		buf := make([]byte, 6)
		if _, err := io.ReadFull(control, buf); err != nil {
			return fail(err)
		}
		relayIP = netip.AddrFrom4([4]byte(buf[:4]))
		relay := netip.AddrPortFrom(relayIP, binary.BigEndian.Uint16(buf[4:]))
		return finishRelay(control, relay, u.Host)
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(control, lenBuf); err != nil {
			return fail(err)
		}
		buf := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(control, buf); err != nil {
			return fail(err)
		}
		host := string(buf[:len(buf)-2])
		port := binary.BigEndian.Uint16(buf[len(buf)-2:])
		addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			return fail(err)
		}
		return finishRelay(control, addr.AddrPort(), u.Host)
	default:
		return fail(fmt.Errorf("socks5 %s: unsupported relay address type %d", u.Host, head[3]))
	}
}

func finishRelay(control net.Conn, relay netip.AddrPort, host string) (*socksRelay, error) {
	if relay.Addr().IsUnspecified() {
		// Relay address left blank: use the proxy host itself.
		proxyIP, err := netip.ParseAddr(splitHost(host))
		if err != nil {
			control.Close()
			return nil, fmt.Errorf("socks5 %s: blank relay address", host)
		}
		relay = netip.AddrPortFrom(proxyIP, relay.Port())
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		control.Close()
		return nil, err
	}
	control.SetDeadline(time.Time{})
	return &socksRelay{control: control, udp: udp, relay: relay}, nil
}

func splitHost(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return host
}

func (r *socksRelay) close() {
	r.control.Close()
	r.udp.Close()
}

func (r *socksRelay) send(buf []byte, dst netip.AddrPort) error {
	if !dst.Addr().Is4() {
		return fmt.Errorf("socks5 relay cannot reach IPv6 endpoint %s", dst)
	}
	packet := make([]byte, 0, 10+len(buf))
	packet = append(packet, 0, 0, 0, 0x01)
	ip := dst.Addr().As4()
	packet = append(packet, ip[:]...)
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], dst.Port())
	packet = append(packet, port[:]...)
	packet = append(packet, buf...)
	_, err := r.udp.WriteToUDPAddrPort(packet, r.relay)
	return err
}

func (r *socksRelay) receiveFunc() conn.ReceiveFunc {
	buf := make([]byte, 65535)
	return func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		for {
			n, _, err := r.udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return 0, err
			}
			if n < 10 || buf[2] != 0 { // RSV + FRAG must be zero
				continue
			}
			var src netip.AddrPort
			var payload []byte
			switch buf[3] {
			case 0x01:
				src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(buf[4:8])),
					binary.BigEndian.Uint16(buf[8:10]))
				payload = buf[10:n]
			case 0x04:
				if n < 22 {
					continue
				}
				src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(buf[4:20])),
					binary.BigEndian.Uint16(buf[20:22]))
				payload = buf[22:n]
			default:
				continue
			}
			sizes[0] = copy(packets[0], payload)
			endpoints[0] = &simpleEndpoint{addr: src}
			return 1, nil
		}
	}
}
