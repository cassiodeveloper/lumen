// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/binary"
	"net"
	"slices"
)

// parseUDPOwners reads a MIB_UDPTABLE_OWNER_PID, or its IPv6 sibling, and lists
// who holds port on ip. A program on every address (0.0.0.0 or ::) only counts
// when nobody has the exact address: Windows delivers to the closest match.
func parseUDPOwners(b []byte, v6 bool, ip net.IP, port uint16) (pids []uint32) {
	row, addr, atPort, atPID := 12, 4, 4, 8
	if v6 {
		row, addr, atPort, atPID = 28, 16, 20, 24 // the address, then its scope
	}
	if len(b) < 4 {
		return nil
	}
	var all []uint32
	n, b := int(binary.LittleEndian.Uint32(b)), b[4:]
	for ; n > 0 && len(b) >= row; n, b = n-1, b[row:] {
		if binary.BigEndian.Uint16(b[atPort:]) != port {
			continue
		}
		pid := binary.LittleEndian.Uint32(b[atPID:])
		switch at := net.IP(b[:addr]); {
		case at.Equal(ip) && !slices.Contains(pids, pid):
			pids = append(pids, pid)
		case at.IsUnspecified() && !slices.Contains(all, pid):
			all = append(all, pid)
		}
	}
	if len(pids) == 0 {
		return all
	}
	return pids
}
