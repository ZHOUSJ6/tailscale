// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package subnetmap

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
)

func TestMapping(t *testing.T) {
	for _, s := range []string{
		"10.0.0.0/24->192.168.0.0/24",
		"2001:db8::/64->fd00:1::/64",
	} {
		m, err := Parse(s)
		if err != nil || m.String() != s {
			t.Fatalf("Parse(%q) = %v, %v", s, m, err)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var str string
		if err := json.Unmarshal(b, &str); err != nil || str != s {
			t.Fatalf("JSON = %s, %v", b, err)
		}
		var got Mapping
		if err := json.Unmarshal(b, &got); err != nil || got != m {
			t.Fatalf("JSON 解码得到 %v, %v", got, err)
		}
	}
}

func TestInvalidMapping(t *testing.T) {
	for _, s := range []string{
		"", "10.0.0.0/8", "bad->10.0.0.0/8", "10.0.0.0/8->bad",
		"10.0.0.0/8->11.0.0.0/8->12.0.0.0/8",
		"10.0.0.1/24->11.0.0.0/24", "10.0.0.0/24->11.0.0.1/24",
		"::ffff:10.0.0.0/120->fd00::/120", "fd00::/120->::ffff:10.0.0.0/120",
		"10.0.0.0/8->fd00::/8", "10.0.0.0/8->11.0.0.0/16",
		"0.0.0.0/0->0.0.0.0/0", "::/0->::/0", "10.0.0.0/8->10.0.0.0/8",
		"fd7a:115c:a1e0:b1a::/64->fd00::/64", "fd00::/64->fd7a:115c:a1e0:b1a::/64",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("接受了无效映射 %q", s)
		}
	}
	p := netip.MustParsePrefix("10.0.0.0/8")
	for _, m := range []Mapping{{Real: p}, {Mapped: p}} {
		if m.Validate() == nil {
			t.Errorf("接受了无效前缀 %v", m)
		}
	}
	var m Mapping
	if json.Unmarshal([]byte(`"bad"`), &m) == nil {
		t.Error("接受了无效的 JSON 映射")
	}
}

func TestValidateAll(t *testing.T) {
	p := netip.MustParsePrefix
	a := Mapping{p("10.0.0.0/24"), p("192.168.0.0/24")}
	b := Mapping{p("10.0.1.0/24"), p("192.168.1.0/24")}
	for _, other := range []Mapping{
		{}, a,
		{p("10.0.0.128/25"), p("172.16.0.0/25")},
		{p("172.16.0.0/25"), p("192.168.0.128/25")},
		{p("192.168.0.0/23"), p("172.16.0.0/23")},
		{p("172.16.0.0/23"), p("10.0.0.0/23")},
	} {
		if ValidateMappings([]Mapping{a, other}) == nil {
			t.Errorf("接受了冲突或无效的映射 %v", other)
		}
	}
	ms := []Mapping{a, b}
	if err := ValidateMappings(ms); err != nil {
		t.Error(err)
	}
	if err := ValidateAll(ms, []netip.Prefix{b.Mapped, a.Mapped, p("0.0.0.0/0"), p("::/0"), p("172.16.0.0/16")}); err != nil {
		t.Error(err)
	}
	for _, routes := range [][]netip.Prefix{
		nil, {}, {a.Mapped}, {p("0.0.0.0/0")}, {a.Mapped, b.Mapped, a.Real},
		{a.Mapped, b.Mapped, p("10.0.0.0/16")}, {a.Mapped, b.Mapped, p("10.0.1.1/32")},
		{a.Mapped, b.Mapped, p("192.168.0.0/16")}, {a.Mapped, b.Mapped, p("192.168.1.0/25")},
	} {
		if ValidateAll(ms, routes) == nil {
			t.Errorf("接受了冲突或缺失的路由 %v", routes)
		}
	}
}

func TestTable(t *testing.T) {
	cases := []struct{ mapping, real, mapped string }{
		{"2001:db8:1:0:2000::/67->fd00:2:0:0:a000::/67", "2001:db8:1:0:3abc::1", "fd00:2:0:0:babc::1"},
		{"10.0.32.0/19->172.16.128.0/19", "10.0.63.255", "172.16.159.255"},
		{"10.1.0.5/32->192.0.2.9/32", "10.1.0.5", "192.0.2.9"},
		{"2001:db8::1/128->fd00::9/128", "2001:db8::1", "fd00::9"},
	}
	var ms []Mapping
	for _, c := range cases {
		m, err := Parse(c.mapping)
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	if empty := NewTable(nil); empty != nil || !empty.Equal(nil) || empty.Equal(ms) {
		t.Fatal("空表比较错误")
	}
	input := slices.Clone(ms)
	tab := NewTable(input)
	if !slices.Equal(input, ms) || !tab.Equal(ms) || tab.Equal(ms[:1]) {
		t.Fatal("快照或映射比较错误")
	}
	slices.SortFunc(ms, Compare)
	input[0] = input[1]
	if !tab.Equal(ms) || tab.Equal(input) {
		t.Fatal("排序或修改输入影响了快照")
	}
	for _, c := range cases {
		real, mapped := netip.MustParseAddr(c.real), netip.MustParseAddr(c.mapped)
		if got, ok := tab.MapInbound(mapped); !ok || got != real {
			t.Errorf("入站 %v 得到 %v, %v", mapped, got, ok)
		}
		if got, ok := tab.MapOutbound(real); !ok || got != mapped {
			t.Errorf("出站 %v 得到 %v, %v", real, got, ok)
		}
		if _, ok := tab.MapInbound(real); ok {
			t.Errorf("入站误匹配 %v", real)
		}
		if _, ok := tab.MapOutbound(mapped); ok {
			t.Errorf("出站误匹配 %v", mapped)
		}
		if n := testing.AllocsPerRun(100, func() {
			tab.MapInbound(mapped)
			tab.MapOutbound(real)
		}); n != 0 {
			t.Errorf("%v 双向查找分配了 %v 次", c.mapping, n)
		}
	}
}
