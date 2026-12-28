// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

package tstun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/net/subnetmap"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/netstack/gro"
)

var testSubnet4 = subnetmap.Mapping{
	Real:   netip.MustParsePrefix("10.0.0.0/16"),
	Mapped: netip.MustParsePrefix("1.2.0.0/16"),
}

var testSubnet6 = subnetmap.Mapping{
	Real:   netip.MustParsePrefix("fd00::/64"),
	Mapped: netip.MustParsePrefix("2001:db8::/64"),
}

func TestSubnetMappingInbound(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), true)
	defer w.Close()
	ms := []subnetmap.Mapping{testSubnet4, testSubnet6}
	w.SetSubnetMappings(ms)
	var sb netipx.IPSetBuilder
	for _, m := range ms {
		sb.AddPrefix(m.Mapped)
	}
	local, err := sb.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	matches := []filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP, ipproto.UDP, ipproto.ICMPv4, ipproto.ICMPv6}),
		Srcs:    nets("5.6.7.8", "2001:db8:1::8"),
		Dsts:    netports("1.2.0.0/16:89", "2001:db8::/64:89"),
	}}
	w.SetFilter(filter.New(matches, nil, local, nil, nil, t.Logf))
	ip := netip.MustParseAddr
	peer4, peer6 := ip("5.6.7.8"), ip("2001:db8:1::8")
	tcp4 := func(dst netip.Addr) []byte {
		b := tcp4syn(peer4.String(), dst.String(), 55, 89)
		b[32] = 5 << 4
		sum := tun.PseudoHeaderChecksum(byte(ipproto.TCP), b[12:16], b[16:20], 20)
		binary.BigEndian.PutUint16(b[36:], ^tun.Checksum(b[20:], sum))
		return b
	}
	echo4 := func(dst netip.Addr) []byte {
		return packet.Generate(packet.ICMP4Header{IP4Header: packet.IP4Header{Src: peer4, Dst: dst}, Type: packet.ICMP4EchoRequest}, make([]byte, 4))
	}
	echo6 := func(dst netip.Addr) []byte {
		return packet.Generate(packet.ICMP6Header{IP6Header: packet.IP6Header{Src: peer6, Dst: dst}, Type: packet.ICMP6EchoRequest}, make([]byte, 4))
	}
	udp6 := func(dst netip.Addr) []byte {
		return packet.Generate(packet.UDP6Header{IP6Header: packet.IP6Header{Src: peer6, Dst: dst}, SrcPort: 55, DstPort: 89}, nil)
	}
	for _, c := range []struct {
		name         string
		mapped, real netip.Addr
		makePacket   func(netip.Addr) []byte
	}{
		{"TCP", ip("1.2.3.4"), ip("10.0.3.4"), tcp4},
		{"UDP4", ip("1.2.3.4"), ip("10.0.3.4"), func(dst netip.Addr) []byte { return udp4(peer4.String(), dst.String(), 55, 89) }},
		{"UDP6", ip("2001:db8::4"), ip("fd00::4"), udp6},
		{"ICMP4", ip("1.2.3.4"), ip("10.0.3.4"), echo4},
		{"ICMP6", ip("2001:db8::4"), ip("fd00::4"), echo6},
	} {
		t.Run(c.name, func(t *testing.T) {
			var connector, netstack netip.Addr
			w.PostFilterPacketInboundFromWireGuardAppConnector.Store(func(p *packet.Parsed, _ *Wrapper) filter.Response {
				connector = p.Dst.Addr()
				return filter.Accept
			})
			w.PostFilterPacketInboundFromWireGuard = func(p *packet.Parsed, _ *Wrapper, g *gro.GRO) (filter.Response, *gro.GRO) {
				netstack = p.Dst.Addr()
				return filter.Accept, g
			}
			b := c.makePacket(c.mapped)
			if n, err := w.Write([][]byte{b}, 0); err != nil || n != 1 {
				t.Fatalf("入站得到 %d, %v", n, err)
			}
			if connector != c.mapped || netstack != c.real {
				t.Fatalf("AppConnector 收到 %v，netstack 收到 %v", connector, netstack)
			}
			var p packet.Parsed
			p.Decode(b)
			if p.Dst.Addr() != c.real || w.GetFilter().RunIn(&p, 0) == filter.Accept {
				t.Fatalf("真实地址 %v 应被过滤器拒绝", p.Dst)
			}
			if !bytes.Equal(b, c.makePacket(c.real)) {
				t.Error("改写后的报文与重新生成的报文不同")
			}
		})
	}
}

func TestSubnetMappingUDPFlow(t *testing.T) {
	const real, mapped, peer = "10.0.3.4", "1.2.3.4", "5.6.7.8"
	for _, path := range []string{"Read", "InjectOutbound", "InjectOutboundPacketBuffer"} {
		t.Run(path, func(t *testing.T) {
			ch, w := newChannelTUN(t.Logf, eventbustest.NewBus(t), true)
			defer w.Close()
			w.SetSubnetMappings([]subnetmap.Mapping{testSubnet4})
			// 端口 33333 没有放行规则，只有建立出站记录后才能收到回包。
			reply := udp4(peer, mapped, 53, 33333)
			var p packet.Parsed
			p.Decode(reply)
			if w.GetFilter().RunIn(&p, 0) == filter.Accept {
				t.Fatal("出站前已放行回包")
			}
			var seen netip.Addr
			w.PreFilterPacketOutboundToWireGuardAppConnectorIntercept.Store(func(p *packet.Parsed, _ *Wrapper) filter.Response {
				seen = p.Src.Addr()
				return filter.Accept
			})
			b := udp4(real, peer, 33333, 53)
			read := w.injectionQueue.Read
			wantSeen := mapped
			switch path {
			case "Read":
				read = w.Read
				wantSeen = real
				go func() { ch.Outbound <- b }()
			case "InjectOutbound":
				if err := w.InjectOutbound(b); err != nil {
					t.Fatal(err)
				}
			case "InjectOutboundPacketBuffer":
				sum := tun.PseudoHeaderChecksum(byte(ipproto.UDP), b[12:16], b[16:20], uint16(len(b)-20))
				binary.BigEndian.PutUint16(b[26:28], sum)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				pkt.GSOOptions = stack.GSO{NeedsCsum: true, L3HdrLen: 20, CsumOffset: 6}
				if err := w.InjectOutboundPacketBuffer(pkt); err != nil {
					t.Fatal(err)
				}
			}
			slab, packets := getSinglePacketReadArgs()
			if n, err := read(slab, packets); err != nil || n != 1 {
				t.Fatalf("出站得到 %d, %v", n, err)
			}
			meta := packets[0]
			got := slab[meta.Offset : meta.Offset+meta.Size]
			if seen.String() != wantSeen || !bytes.Equal(got, udp4(mapped, peer, 33333, 53)) {
				t.Fatalf("AppConnector 收到 %v，出站报文为 %x", seen, got)
			}
			if r, _ := w.filterPacketInboundFromWireGuard(&p, nil, nil, nil); r != filter.Accept || !bytes.Equal(reply, udp4(peer, real, 53, 33333)) {
				t.Fatalf("回包处理结果 %v，目标地址 %v", r, p.Dst)
			}
		})
	}
}

func TestSubnetMappingGSO(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), true)
	defer w.Close()
	w.Start()
	w.SetSubnetMappings([]subnetmap.Mapping{testSubnet4})
	tcp := make([]byte, 20+1500)
	tcp[12] = 5 << 4
	b := packet.Generate(packet.IP4Header{Src: netip.MustParseAddr("10.0.3.4"), Dst: netip.MustParseAddr("5.6.7.8"), IPProto: ipproto.TCP}, tcp)
	sum := tun.PseudoHeaderChecksum(byte(ipproto.TCP), b[12:16], b[16:20], uint16(len(tcp)))
	binary.BigEndian.PutUint16(b[36:], sum)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, NeedsCsum: true, L3HdrLen: 20, CsumOffset: 16, MSS: 1000}
	if err := w.InjectOutboundPacketBuffer(pkt); err != nil {
		t.Fatal(err)
	}
	slab := make([]byte, 4096)
	packets := make([]tun.ReadPacket, 2)
	if n, err := w.injectionQueue.Read(slab, packets); err != nil || n != 2 {
		t.Fatalf("分段得到 %d, %v", n, err)
	}
	for _, meta := range packets {
		b := slab[meta.Offset : meta.Offset+meta.Size]
		sum := tun.PseudoHeaderChecksum(byte(ipproto.TCP), b[12:16], b[16:20], uint16(len(b)-20))
		if netip.AddrFrom4([4]byte(b[12:16])).String() != "1.2.3.4" || tun.Checksum(b[:20], 0) != 0xffff || tun.Checksum(b[20:], sum) != 0xffff {
			t.Errorf("分段后的地址或校验和错误 %x", b[:40])
		}
	}
}

func TestSubnetMappingICMPError(t *testing.T) {
	_, w := newFakeTUN(t.Logf, eventbustest.NewBus(t), false)
	defer w.Close()
	w.Start()
	w.SetSubnetMappings([]subnetmap.Mapping{testSubnet4, testSubnet6})
	ip := netip.MustParseAddr
	for _, c := range []struct{ real, mapped, peer netip.Addr }{
		{ip("10.0.3.4"), ip("1.2.3.4"), ip("5.6.7.8")},
		{ip("fd00::4"), ip("2001:db8::4"), ip("2001:db8:1::8")},
	} {
		// 差错报文引用反向发送的原始包。
		icmp := func(src, dst, innerSrc, innerDst netip.Addr) []byte {
			var h packet.Header
			if src.Is4() {
				h = packet.IP4Header{Src: innerSrc, Dst: innerDst, IPProto: ipproto.UDP}
			} else {
				h = packet.IP6Header{Src: innerSrc, Dst: innerDst, IPProto: ipproto.UDP}
			}
			var orig packet.Parsed
			orig.Decode(packet.Generate(h, make([]byte, 8)))
			return packet.GenerateICMPHostUnreachable(src, dst, &orig)
		}
		in := icmp(c.peer, c.mapped, c.mapped, c.peer)
		if n, err := w.Write([][]byte{in}, 0); err != nil || n != 1 || !bytes.Equal(in, icmp(c.peer, c.real, c.real, c.peer)) {
			t.Fatalf("入站差错报文错误 %d, %v, %x", n, err, in)
		}
		for _, outer := range []netip.Addr{c.real, c.peer.Next()} {
			// 中间路由器也会发出差错报文，此时仅内层地址命中。
			wantOuter := outer
			if outer == c.real {
				wantOuter = c.mapped
			}
			if err := w.InjectOutbound(icmp(outer, c.peer, c.peer, c.real)); err != nil {
				t.Fatal(err)
			}
			slab, packets := getSinglePacketReadArgs()
			if n, err := w.injectionQueue.Read(slab, packets); err != nil || n != 1 {
				t.Fatalf("出站得到 %d, %v", n, err)
			}
			meta := packets[0]
			got := slab[meta.Offset : meta.Offset+meta.Size]
			if !bytes.Equal(got, icmp(wantOuter, c.peer, c.peer, c.mapped)) {
				t.Fatalf("出站差错报文错误 %x", got)
			}
		}
	}
}

func TestSetSubnetMappings(t *testing.T) {
	ch, w := newChannelTUN(t.Logf, eventbustest.NewBus(t), false)
	defer w.Close()
	ch.Inbound = make(chan []byte, 1)
	check := func(real, mapped string) {
		t.Helper()
		const peer = "5.6.7.8"
		go func() { ch.Outbound <- udp4(real, peer, 89, 53) }()
		slab, packets := getSinglePacketReadArgs()
		if n, err := w.Read(slab, packets); err != nil || n != 1 {
			t.Fatalf("出站得到 %d, %v", n, err)
		}
		meta := packets[0]
		if got := slab[meta.Offset : meta.Offset+meta.Size]; !bytes.Equal(got, udp4(mapped, peer, 89, 53)) {
			t.Fatalf("出站源地址应为 %v，报文为 %x", mapped, got)
		}
		if n, err := w.Write([][]byte{udp4(peer, mapped, 53, 89)}, 0); err != nil || n != 1 {
			t.Fatalf("入站得到 %d, %v", n, err)
		}
		if got := <-ch.Inbound; !bytes.Equal(got, udp4(peer, real, 53, 89)) {
			t.Fatalf("入站目标地址应为 %v，报文为 %x", real, got)
		}
	}
	check("10.0.3.4", "10.0.3.4")
	w.SetSubnetMappings([]subnetmap.Mapping{testSubnet4, testSubnet6})
	tab := w.subnetMap.Load()
	w.SetSubnetMappings([]subnetmap.Mapping{testSubnet6, testSubnet4})
	if w.subnetMap.Load() != tab {
		t.Fatal("只调整顺序时不应重建映射表")
	}
	check("10.0.3.4", "1.2.3.4")
	next := testSubnet4
	next.Mapped = netip.MustParsePrefix("192.168.0.0/16")
	w.SetSubnetMappings([]subnetmap.Mapping{next})
	check("10.0.3.4", "192.168.3.4")
	w.SetSubnetMappings([]subnetmap.Mapping{})
	if w.subnetMap.Load() != nil {
		t.Fatal("映射表未清空")
	}
	check("10.0.3.4", "10.0.3.4")
}
