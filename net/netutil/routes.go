// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netutil

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"tailscale.com/net/subnetmap"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/views"
)

// ValidateViaPrefix checks that the IP prefix is a valid 4via6 route.
// It verifies that the prefix is in the Tailscale via range, has a prefix
// length between /96 and /128, and that the embedded site ID is in the
// range 0–65535.
func ValidateViaPrefix(ipp netip.Prefix) error {
	if !tsaddr.IsViaPrefix(ipp) {
		return fmt.Errorf("%v is not a 4-in-6 prefix", ipp)
	}
	if ipp.Bits() < (128 - 32) {
		return fmt.Errorf("%v 4-in-6 prefix must be at least a /%v", ipp, 128-32)
	}
	a := ipp.Addr().As16()
	// The first 64 bits of a are the via prefix.
	// The next 32 bits are the "site ID".
	// The last 32 bits are the IPv4.
	//
	// We used to only allow advertising site IDs from 0-255, but we have
	// since relaxed this (as of 2024-01) to allow IDs from 0-65535.
	siteID := binary.BigEndian.Uint32(a[8:12])
	if siteID > 0xFFFF {
		return fmt.Errorf("route %v contains invalid site ID %08x; must be 0xffff or less", ipp, siteID)
	}
	return nil
}

// CalcAdvertiseRoutes calculates the requested routes to be advertised by a node.
// advertiseRoutes is the user-provided, comma-separated list of routes (IP addresses or CIDR prefixes) to advertise.
// advertiseDefaultRoute indicates whether the node should act as an exit node and advertise default routes.
func CalcAdvertiseRoutes(advertiseRoutes string, advertiseDefaultRoute bool) ([]netip.Prefix, error) {
	routes, _, err := calcAdvertiseRoutes(advertiseRoutes, advertiseDefaultRoute, false)
	return routes, err
}

// CalcAdvertiseRoutesAndMappings 解析逗号分隔的普通路由和网段映射。
func CalcAdvertiseRoutesAndMappings(advertiseRoutes string, advertiseDefaultRoute bool) (routes []netip.Prefix, mappings []subnetmap.Mapping, err error) {
	return calcAdvertiseRoutes(advertiseRoutes, advertiseDefaultRoute, true)
}

func calcAdvertiseRoutes(advertiseRoutes string, advertiseDefaultRoute, allowMappings bool) (routes []netip.Prefix, mappings []subnetmap.Mapping, err error) {
	routeMap := map[netip.Prefix]bool{}
	if advertiseRoutes != "" {
		var default4, default6 bool
		advroutes := strings.SplitSeq(advertiseRoutes, ",")
		for s := range advroutes {
			if allowMappings && strings.Contains(s, "->") {
				m, err := subnetmap.Parse(s)
				if err != nil {
					return nil, nil, err
				}
				mappings = append(mappings, m)
				routeMap[m.Mapped] = true
				continue
			}
			ipp, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not a valid IP address or CIDR prefix", s)
			}
			if ipp != ipp.Masked() {
				return nil, nil, fmt.Errorf("%s has non-address bits set; expected %s", ipp, ipp.Masked())
			}
			if tsaddr.IsViaPrefix(ipp) {
				if err := ValidateViaPrefix(ipp); err != nil {
					return nil, nil, err
				}
			}
			if ipp == tsaddr.AllIPv4() {
				default4 = true
			} else if ipp == tsaddr.AllIPv6() {
				default6 = true
			}
			routeMap[ipp] = true
		}
		if default4 && !default6 {
			return nil, nil, fmt.Errorf("%s advertised without its IPv6 counterpart, please also advertise %s", tsaddr.AllIPv4(), tsaddr.AllIPv6())
		} else if default6 && !default4 {
			return nil, nil, fmt.Errorf("%s advertised without its IPv4 counterpart, please also advertise %s", tsaddr.AllIPv6(), tsaddr.AllIPv4())
		}
	}
	if advertiseDefaultRoute {
		routeMap[tsaddr.AllIPv4()] = true
		routeMap[tsaddr.AllIPv6()] = true
	}
	if len(routeMap) == 0 {
		return nil, nil, nil
	}
	routes = make([]netip.Prefix, 0, len(routeMap))
	for r := range routeMap {
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Bits() != routes[j].Bits() {
			return routes[i].Bits() < routes[j].Bits()
		}
		return routes[i].Addr().Less(routes[j].Addr())
	})
	slices.SortFunc(mappings, subnetmap.Compare)
	mappings = slices.Compact(mappings)
	if err := subnetmap.ValidateAll(mappings, routes); err != nil {
		return nil, nil, err
	}
	return routes, mappings, nil
}

// FormatAdvertiseRoutes 按路由顺序还原映射写法，省略出口路由。
func FormatAdvertiseRoutes(routes []netip.Prefix, mappings []subnetmap.Mapping) string {
	byMapped := make(map[netip.Prefix]subnetmap.Mapping, len(mappings))
	for _, m := range mappings {
		byMapped[m.Mapped] = m
	}
	var sb strings.Builder
	for i, r := range tsaddr.WithoutExitRoutes(views.SliceOf(routes)).All() {
		if i > 0 {
			sb.WriteByte(',')
		}
		if m, ok := byMapped[r]; ok {
			sb.WriteString(m.String())
		} else {
			sb.WriteString(r.String())
		}
	}
	return sb.String()
}
