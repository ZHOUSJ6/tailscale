// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package subnetmap 提供真实网段与对外公布网段之间的一对一地址映射。
package subnetmap

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gaissmai/bart"
	"tailscale.com/net/tsaddr"
)

// Mapping 将真实网段 Real 映射到对外公布的 Mapped 网段。
type Mapping struct {
	Real   netip.Prefix
	Mapped netip.Prefix
}

// Parse 解析“真实网段->映射网段”。
func Parse(s string) (Mapping, error) {
	left, right, ok := strings.Cut(s, "->")
	if !ok || strings.Contains(right, "->") {
		return Mapping{}, fmt.Errorf("网段映射 %q 应包含一个 ->", s)
	}
	real, err := netip.ParsePrefix(left)
	if err != nil {
		return Mapping{}, fmt.Errorf("真实网段 %q 无效", left)
	}
	mapped, err := netip.ParsePrefix(right)
	if err != nil {
		return Mapping{}, fmt.Errorf("映射网段 %q 无效", right)
	}
	m := Mapping{Real: real, Mapped: mapped}
	if err := m.Validate(); err != nil {
		return Mapping{}, err
	}
	return m, nil
}

// Validate 检查单条映射。
func (m Mapping) Validate() error {
	for _, p := range [...]netip.Prefix{m.Real, m.Mapped} {
		switch {
		case !p.IsValid() || p.Addr().Is4In6():
			return fmt.Errorf("无效的映射前缀 %v", p)
		case p != p.Masked():
			return fmt.Errorf("请将 %v 写为 %v", p, p.Masked())
		case p.Bits() == 0:
			return fmt.Errorf("不能映射默认路由 %v", p)
		case tsaddr.IsViaPrefix(p):
			return fmt.Errorf("不能映射 Tailscale 的 4via6 网段 %v", p)
		}
	}
	switch {
	case m.Real.Addr().BitLen() != m.Mapped.Addr().BitLen():
		return fmt.Errorf("映射 %v 两端的 IP 版本必须相同", m)
	case m.Real.Bits() != m.Mapped.Bits():
		return fmt.Errorf("映射 %v 两端的前缀长度必须相同", m)
	case m.Real == m.Mapped:
		return fmt.Errorf("网段 %v 不能映射到自身", m.Real)
	}
	return nil
}

// ValidateMappings 检查映射是否合法、彼此是否重叠。
func ValidateMappings(mappings []Mapping) error {
	for i, m := range mappings {
		if err := m.Validate(); err != nil {
			return err
		}
		for _, other := range mappings[:i] {
			if m.Real.Overlaps(other.Real) || m.Mapped.Overlaps(other.Mapped) ||
				m.Real.Overlaps(other.Mapped) || m.Mapped.Overlaps(other.Real) {
				return fmt.Errorf("映射 %v 和 %v 的网段重叠", m, other)
			}
		}
	}
	return nil
}

// ValidateAll 要求公布所有映射网段，其余非默认路由不能与映射的任一端重叠。
func ValidateAll(mappings []Mapping, advertiseRoutes []netip.Prefix) error {
	if err := ValidateMappings(mappings); err != nil {
		return err
	}
	for _, m := range mappings {
		if !slices.Contains(advertiseRoutes, m.Mapped) {
			return fmt.Errorf("公布的路由缺少映射网段 %v", m.Mapped)
		}
		for _, p := range advertiseRoutes {
			if p.Bits() != 0 && p != m.Mapped && (p.Overlaps(m.Real) || p.Overlaps(m.Mapped)) {
				return fmt.Errorf("路由 %v 与映射 %v 重叠", p, m)
			}
		}
	}
	return nil
}

func (m Mapping) String() string {
	return m.Real.String() + "->" + m.Mapped.String()
}

func (m Mapping) MarshalText() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return []byte(m.String()), nil
}

func (m *Mapping) UnmarshalText(b []byte) error {
	v, err := Parse(string(b))
	if err != nil {
		return err
	}
	*m = v
	return nil
}

// Compare 先比较真实网段，再比较映射网段。
func Compare(a, b Mapping) int {
	if n := a.Real.Compare(b.Real); n != 0 {
		return n
	}
	return a.Mapped.Compare(b.Mapped)
}

// Table 是只读的双向映射表。
type Table struct {
	mappings     []Mapping
	mappedToReal bart.Table[Mapping]
	realToMapped bart.Table[Mapping]
}

// NewTable 为已校验的映射创建快照。空列表返回 nil。
func NewTable(mappings []Mapping) *Table {
	if len(mappings) == 0 {
		return nil
	}
	t := &Table{mappings: slices.Clone(mappings)}
	slices.SortFunc(t.mappings, Compare)
	for _, m := range t.mappings {
		t.mappedToReal.Insert(m.Mapped, m)
		t.realToMapped.Insert(m.Real, m)
	}
	return t
}

// Equal 比较映射内容，忽略顺序。nil 表等同于空列表。
func (t *Table) Equal(mappings []Mapping) bool {
	if t == nil {
		return len(mappings) == 0
	}
	if len(t.mappings) != len(mappings) {
		return false
	}
	if !slices.IsSortedFunc(mappings, Compare) {
		mappings = slices.Clone(mappings)
		slices.SortFunc(mappings, Compare)
	}
	return slices.Equal(t.mappings, mappings)
}

// MapInbound 将入站目标地址还原为真实地址。
func (t *Table) MapInbound(dst netip.Addr) (netip.Addr, bool) {
	m, ok := t.mappedToReal.Lookup(dst)
	if !ok {
		return netip.Addr{}, false
	}
	return replacePrefix(dst, m.Real), true
}

// MapOutbound 将出站源地址改为映射地址。
func (t *Table) MapOutbound(src netip.Addr) (netip.Addr, bool) {
	m, ok := t.realToMapped.Lookup(src)
	if !ok {
		return netip.Addr{}, false
	}
	return replacePrefix(src, m.Mapped), true
}

func replacePrefix(ip netip.Addr, prefix netip.Prefix) netip.Addr {
	// As16 将 IPv4 放在末尾 32 位，前 96 位也随前缀一起复制。
	addr, network := ip.As16(), prefix.Addr().As16()
	bits := 128 - ip.BitLen() + prefix.Bits()
	n := bits / 8
	copy(addr[:n], network[:n])
	if rem := bits % 8; rem != 0 {
		addr[n] = network[n] | (addr[n] & (0xff >> rem))
	}
	if ip.Is4() {
		return netip.AddrFrom4([4]byte(addr[12:]))
	}
	return netip.AddrFrom16(addr)
}
