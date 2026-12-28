// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/net/packet"
	"tailscale.com/net/subnetmap"
	"tailscale.com/net/tstun"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
)

func TestSubnetMapTCP(t *testing.T) {
	logf := tstest.WhileTestRunningLogger(t)
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	eng, err := wgengine.NewFakeUserspaceEngine(logf, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// 单独使用一个 TUN，让测试直接读取发往 WireGuard 的回包。
	w := tstun.Wrap(logf, tstun.NewFake(), new(usermetric.Registry), sys.Bus.Get())
	defer w.Close()
	ns, err := Create(logf, w, eng, sys.MagicSock.Get(), sys.Dialer.Get(), sys.DNSManager.Get(), sys.ProxyMapper())
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	ns.ProcessSubnets = true
	m := subnetmap.Mapping{Real: netip.MustParsePrefix("192.0.2.0/24"), Mapped: netip.MustParsePrefix("10.1.1.0/24")}
	peer := netip.MustParseAddr("100.101.102.103")
	real := netip.MustParseAddr("192.0.2.9")
	mapped := netip.MustParseAddr("10.1.1.9")
	const sport, dport = 1234, 4567
	w.SetSubnetMappings([]subnetmap.Mapping{m})
	var sb netipx.IPSetBuilder
	sb.AddPrefix(m.Mapped)
	local, err := sb.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	w.SetFilter(filter.New([]filter.Match{{
		IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
		Srcs:    []netip.Prefix{netip.PrefixFrom(peer, 32)},
		Dsts:    []filter.NetPortRange{{Net: m.Mapped, Ports: filter.PortRange{First: dport, Last: dport}}},
	}}, nil, local, nil, nil, logf))

	// 用本地监听器模拟真实网段的服务，同时记录转发器选择的目标。
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialed := make(chan string, 1)
	ns.forwardDialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed <- address
		return new(net.Dialer).DialContext(ctx, network, ln.Addr().String())
	}
	if err := ns.Start(nil); err != nil {
		t.Fatal(err)
	}
	w.Start()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var q packet.Parsed
	q.Decode(tcp4syn(t, peer, real, sport, dport))
	if w.GetFilter().RunIn(&q, 0) == filter.Accept {
		t.Fatal("过滤器放行了真实地址")
	}

	send := func(b []byte) {
		t.Helper()
		if n, err := w.Write([][]byte{b}, 0); err != nil || n != 0 {
			t.Fatalf("netstack 未接管报文 %d, %v", n, err)
		}
		q.Decode(b)
		if q.Dst != netip.AddrPortFrom(real, dport) {
			t.Fatalf("入站目标为 %v", q.Dst)
		}
	}
	read := func() header.TCP {
		t.Helper()
		pkts, err := w.ForTest().ReadN(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		ip := header.IPv4(pkts[0])
		var p packet.Parsed
		p.Decode(ip)
		if p.Src != netip.AddrPortFrom(mapped, dport) || p.Dst != netip.AddrPortFrom(peer, sport) || p.IPProto != ipproto.TCP {
			t.Fatalf("回包地址错误 %v", &p)
		}
		tcp := header.TCP(ip.Payload())
		data := tcp.Payload()
		if !ip.IsChecksumValid() || !tcp.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), checksum.Checksum(data, 0), uint16(len(data))) {
			t.Fatal("回包校验和错误")
		}
		return tcp
	}

	send(tcp4syn(t, peer, mapped, sport, dport))
	select {
	case dst := <-dialed:
		if dst != netip.AddrPortFrom(real, dport).String() {
			t.Fatalf("转发目标为 %v", dst)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	synAck := read()
	if synAck.Flags() != header.TCPFlagSyn|header.TCPFlagAck || synAck.AckNumber() != 1 {
		t.Fatalf("握手回包错误 %v", synAck.Flags())
	}
	ack := header.IPv4(tcp4syn(t, peer, mapped, sport, dport))
	tcp := header.TCP(ack.Payload())
	tcp.SetFlags(uint8(header.TCPFlagAck))
	tcp.SetSequenceNumber(1)
	tcp.SetAckNumber(synAck.SequenceNumber() + 1)
	tcp.SetChecksum(0)
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ack.SourceAddress(), ack.DestinationAddress(), uint16(len(tcp)))
	tcp.SetChecksum(^tcp.CalculateChecksum(sum))
	send(ack)

	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const msg = "subnet reply"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if data := read().Payload(); string(data) != msg {
		t.Fatalf("回包内容为 %q", data)
	}
}
