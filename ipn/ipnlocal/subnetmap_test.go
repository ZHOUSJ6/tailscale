// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/net/packet"
	"tailscale.com/net/subnetmap"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

func TestSubnetMapEditPrefs(t *testing.T) {
	b := newTestLocalBackend(t)
	p := netip.MustParsePrefix
	a := subnetmap.Mapping{Real: p("192.168.1.0/24"), Mapped: p("10.1.1.0/24")}
	bad := subnetmap.Mapping{Real: p("192.168.1.128/25"), Mapped: p("10.2.1.0/25")}
	for _, prefs := range []ipn.Prefs{
		{SubnetMappings: []subnetmap.Mapping{a}},
		{SubnetMappings: []subnetmap.Mapping{{Real: a.Real, Mapped: a.Real}}, AdvertiseRoutes: []netip.Prefix{a.Real}},
		{SubnetMappings: []subnetmap.Mapping{a, bad}, AdvertiseRoutes: []netip.Prefix{a.Mapped, bad.Mapped}},
		{SubnetMappings: []subnetmap.Mapping{a}, AdvertiseRoutes: []netip.Prefix{a.Mapped, a.Real}},
	} {
		if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: prefs, AdvertiseRoutesSet: true, SubnetMappingsSet: true}); err == nil {
			t.Errorf("接受了无效配置 %v", prefs.Pretty())
		}
	}
	b.ForTest().SetNetMap(&netmap.NetworkMap{SelfNode: (&tailcfg.Node{}).View()})
	w := b.sys.Tun.Get()
	second := subnetmap.Mapping{Real: p("192.168.2.0/24"), Mapped: p("10.1.2.0/24")}
	routes := []netip.Prefix{a.Mapped, second.Mapped}
	_, err := b.EditPrefs(&ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{AdvertiseRoutes: routes, SubnetMappings: []subnetmap.Mapping{a, second}},
		AdvertiseRoutesSet: true, SubnetMappingsSet: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	got := slices.Clone(b.hostinfo.RoutableIPs)
	b.mu.Unlock()
	if !slices.Equal(got, routes) {
		t.Fatalf("公布了 %v", got)
	}

	// 回显应答只需通过本地网段检查，不依赖额外的放行规则。
	reply := func(dst netip.Addr) []byte {
		return packet.Generate(packet.ICMP4Header{IP4Header: packet.IP4Header{Src: netip.MustParseAddr("100.64.0.7"), Dst: dst}, Type: packet.ICMP4EchoReply}, make([]byte, 4))
	}
	allowed := func(dst netip.Addr) bool {
		var q packet.Parsed
		q.Decode(reply(dst))
		return w.GetFilter().RunIn(&q, 0) == filter.Accept
	}
	checkDst := func(dst, want netip.Addr) {
		t.Helper()
		buf := reply(dst)
		if n, err := w.Write([][]byte{buf}, 0); err != nil || n != 1 {
			t.Fatalf("入站得到 %d, %v", n, err)
		}
		var q packet.Parsed
		q.Decode(buf)
		if q.Dst.Addr() != want {
			t.Fatalf("%v 改为 %v，期望 %v", dst, q.Dst.Addr(), want)
		}
	}
	mapped, real := a.Mapped.Addr().Next(), a.Real.Addr().Next()
	if !allowed(mapped) || allowed(real) {
		t.Fatal("过滤器应只允许映射网段")
	}
	checkDst(mapped, real)
	checkDst(second.Mapped.Addr().Next(), second.Real.Addr().Next())
	view, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: routes[:1]}, AdvertiseRoutesSet: true})
	if err != nil || !slices.Equal(view.SubnetMappings().AsSlice(), []subnetmap.Mapping{a}) || allowed(second.Mapped.Addr()) {
		t.Fatalf("裁剪映射得到 %v, %v", view, err)
	}
	checkDst(mapped, real)
	a.Real = p("192.168.3.0/24")
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{SubnetMappings: []subnetmap.Mapping{a}}, SubnetMappingsSet: true}); err != nil {
		t.Fatal(err)
	}
	checkDst(mapped, a.Real.Addr().Next())
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{SubnetMappingsSet: true}); err != nil {
		t.Fatal(err)
	}
	checkDst(mapped, mapped)
}
