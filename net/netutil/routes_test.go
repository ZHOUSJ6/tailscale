// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netutil

import (
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/net/tsaddr"
)

func TestAdvertiseRoutesAndMappings(t *testing.T) {
	const v4 = "192.168.1.0/24->10.1.1.0/24"
	const v6 = "fd00::/64->2001:db8::/64"
	const plain = "172.16.0.0/16"
	if _, err := CalcAdvertiseRoutes(plain+","+v4, false); err == nil {
		t.Fatal("旧接口接受了网段映射")
	}
	routes, ms, err := CalcAdvertiseRoutesAndMappings(v6+","+plain+","+v4+","+v4+",10.1.1.0/24,"+plain, true)
	if err != nil {
		t.Fatal(err)
	}
	p := netip.MustParsePrefix
	want := []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6(), p(plain), p("10.1.1.0/24"), p("2001:db8::/64")}
	if !slices.Equal(routes, want) || len(ms) != 2 || ms[0].String() != v4 || ms[1].String() != v6 {
		t.Fatalf("解析得到 %v, %v", routes, ms)
	}
	s := FormatAdvertiseRoutes(routes, ms)
	if s != plain+","+v4+","+v6 {
		t.Fatal(s)
	}
	r2, m2, err := CalcAdvertiseRoutesAndMappings(s+",::/0,0.0.0.0/0", false)
	if err != nil || !slices.Equal(routes, r2) || !slices.Equal(ms, m2) {
		t.Fatalf("往返得到 %v, %v, %v", r2, m2, err)
	}
	for _, bad := range []string{
		"0.0.0.0/0", "::/0", "10.2.0.1/24", "fd7a:115c:a1e0:b1a::/80", "fd7a:115c:a1e0:b1a:1::/96",
		"10.0.0.0/8->", "192.168.1.0/25", "10.1.0.0/16", "10.1.1.0/24->10.3.0.0/24", "172.16.0.0/24->10.1.1.0/24",
	} {
		if _, _, err := CalcAdvertiseRoutesAndMappings(v4+","+bad, false); err == nil {
			t.Errorf("接受了无效路由 %q", bad)
		}
	}
	if r, m, err := CalcAdvertiseRoutesAndMappings("", false); err != nil || r != nil || m != nil || FormatAdvertiseRoutes(r, m) != "" {
		t.Fatalf("清空得到 %v, %v, %v", r, m, err)
	}
}
