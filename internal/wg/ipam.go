package wg

import (
	"fmt"
	"net"
	"strings"
)

type IPAllocator struct {
	subnet *net.IPNet
	server net.IP
}

func NewIPAllocator(cidr string) (*IPAllocator, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("parse cidr: %w", err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("only IPv4 subnets are supported")
	}
	// server address is network + 1
	server := make(net.IP, len(ip4))
	copy(server, ip4)
	server = server.Mask(ipnet.Mask).To4()
	server[3]++
	if !ipnet.Contains(server) {
		var ok bool
		server, ok = addOffset(ipnet, 1)
		if !ok {
			return nil, fmt.Errorf("subnet too small")
		}
	}
	return &IPAllocator{subnet: ipnet, server: server}, nil
}

func (a *IPAllocator) ServerIP() net.IP {
	out := make(net.IP, len(a.server))
	copy(out, a.server)
	return out
}

func (a *IPAllocator) ServerAddressCIDR() string {
	ones, _ := a.subnet.Mask.Size()
	return fmt.Sprintf("%s/%d", a.server.String(), ones)
}

func (a *IPAllocator) ServerPeerCIDR() string {
	ones, _ := a.subnet.Mask.Size()
	return fmt.Sprintf("%s/%d", a.server.String(), ones)
}

func (a *IPAllocator) Subnet() *net.IPNet {
	return &net.IPNet{IP: append(net.IP(nil), a.subnet.IP...), Mask: append(net.IPMask(nil), a.subnet.Mask...)}
}

func (a *IPAllocator) Network() net.IP {
	n := a.subnet.IP.Mask(a.subnet.Mask).To4()
	out := make(net.IP, len(n))
	copy(out, n)
	return out
}

func (a *IPAllocator) Broadcast() (net.IP, bool) {
	n := a.Network()
	last := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		last[i] = n[i] | ^a.subnet.Mask[i]
	}
	return last, true
}

func (a *IPAllocator) Next(usedCIDRs []string) (string, error) {
	used := map[string]bool{}
	for _, c := range usedCIDRs {
		c = strings.TrimSpace(c)
		ip, _, err := net.ParseCIDR(c)
		if err != nil {
			ip = net.ParseIP(c)
		}
		if ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				used[ip4.String()] = true
			}
		}
	}
	used[a.server.String()] = true
	network := a.Network()
	broadcast, _ := a.Broadcast()

	ones, bits := a.subnet.Mask.Size()
	hostCount := 1 << uint(bits-ones)
	for i := 2; i < hostCount-1; i++ { // skip network(0), server(1), broadcast(last)
		ip, ok := addOffset(a.subnet, i)
		if !ok {
			continue
		}
		if ip.Equal(network) || ip.Equal(broadcast) || ip.Equal(a.server) {
			continue
		}
		if used[ip.String()] {
			continue
		}
		return fmt.Sprintf("%s/32", ip.String()), nil
	}
	for i := 1; i < hostCount; i++ {
		ip, ok := addOffset(a.subnet, i)
		if !ok {
			continue
		}
		if ip.Equal(network) || ip.Equal(broadcast) || ip.Equal(a.server) {
			continue
		}
		if used[ip.String()] {
			continue
		}
		return fmt.Sprintf("%s/32", ip.String()), nil
	}
	return "", fmt.Errorf("no available IPs in subnet %s", a.subnet.String())
}

func (a *IPAllocator) ValidatePeerAllowedIPs(cidrs []string) error {
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		ip, _, err := net.ParseCIDR(c)
		if err != nil {
			ip = net.ParseIP(c)
			if ip == nil {
				return fmt.Errorf("invalid IP/CIDR %q", c)
			}
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return fmt.Errorf("only IPv4 peer addresses are supported: %q", c)
		}
		if !a.subnet.Contains(ip4) {
			return fmt.Errorf("IP %s is outside subnet %s", ip4.String(), a.subnet.String())
		}
		if ip4.Equal(a.server) {
			return fmt.Errorf("IP %s is reserved for the server", ip4.String())
		}
	}
	return nil
}

func addOffset(ipnet *net.IPNet, offset int) (net.IP, bool) {
	base := ipnet.IP.Mask(ipnet.Mask).To4()
	if base == nil {
		return nil, false
	}
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	n += uint32(offset)
	out := net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).To4()
	if !ipnet.Contains(out) {
		return nil, false
	}
	return out, true
}
