// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package bypass

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/types/ipproto"
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

var (
	modIPHelper         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtTCPTable  = modIPHelper.NewProc("GetExtendedTcpTable")
	procGetExtUDPTable  = modIPHelper.NewProc("GetExtendedUdpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr [4]byte
	LocalPort uint32
	OwningPID uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeID uint32
	LocalPort    uint32
	OwningPID    uint32
}

type procInfo struct {
	fullPath  string
	baseName  string
	expiresAt time.Time
}

type processFinder struct {
	mu       sync.RWMutex
	pidCache map[uint32]procInfo
}

func newProcessFinder() *processFinder {
	return &processFinder{
		pidCache: make(map[uint32]procInfo, 256),
	}
}

func htons16FromDword(v uint32) uint16 {
	return binary.BigEndian.Uint16([]byte{byte(v), byte(v >> 8)})
}

// findProcess locates the owning process full path and base name for a local
// socket identified by protocol, local addr:port, and (for TCP) remote addr:port.
// Modeled after mihomo's component/process/process_windows.go.
func (pf *processFinder) findProcess(proto ipproto.Proto, src, dst netip.AddrPort) (pid uint32, fullPath, baseName string, ok bool) {
	switch proto {
	case ipproto.TCP:
		pid, ok = findTCPPID(src, dst)
	case ipproto.UDP:
		pid, ok = findUDPPID(src)
	default:
		return 0, "", "", false
	}
	if !ok || pid == 0 {
		return 0, "", "", false
	}
	fullPath, baseName = pf.lookupPID(pid)
	return pid, fullPath, baseName, fullPath != "" || baseName != ""
}

func (pf *processFinder) lookupPID(pid uint32) (fullPath, baseName string) {
	now := time.Now()
	pf.mu.RLock()
	if info, ok := pf.pidCache[pid]; ok && now.Before(info.expiresAt) {
		pf.mu.RUnlock()
		return info.fullPath, info.baseName
	}
	pf.mu.RUnlock()

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(h)

	var buf [windows.MAX_LONG_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", ""
	}
	fullPath = windows.UTF16ToString(buf[:size])
	baseName = filepath.Base(fullPath)

	pf.mu.Lock()
	if len(pf.pidCache) > 2048 {
		for k, v := range pf.pidCache {
			if now.After(v.expiresAt) {
				delete(pf.pidCache, k)
			}
		}
	}
	pf.pidCache[pid] = procInfo{
		fullPath:  fullPath,
		baseName:  baseName,
		expiresAt: now.Add(15 * time.Second),
	}
	pf.mu.Unlock()
	return fullPath, baseName
}

func getExtendedTable(proc *windows.LazyProc, family uint32, tableClass uint32) ([]byte, error) {
	size := uint32(16 * 1024)
	for range 4 {
		buf := make([]byte, size)
		r1, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE (faster)
			uintptr(family),
			uintptr(tableClass),
			0,
		)
		if r1 == 0 {
			return buf[:size], nil
		}
		if windows.Errno(r1) == windows.ERROR_INSUFFICIENT_BUFFER {
			size += 4096
			continue
		}
		return nil, windows.Errno(r1)
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

func findTCPPID(src, dst netip.AddrPort) (uint32, bool) {
	srcAddr := src.Addr().Unmap()
	dstAddr := dst.Addr().Unmap()
	if srcAddr.Is4() {
		buf, err := getExtendedTable(procGetExtTCPTable, windows.AF_INET, tcpTableOwnerPIDAll)
		if err != nil || len(buf) < 4 {
			return 0, false
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
			count = uint32((uintptr(len(buf)) - 4) / rowSize)
		}
		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		wantSrc := srcAddr.As4()
		wantDst := dstAddr.As4()
		wantSrcPort := src.Port()
		wantDstPort := dst.Port()

		var fallbackPID uint32
		for i := range rows {
			r := &rows[i]
			if htons16FromDword(r.LocalPort) != wantSrcPort {
				continue
			}
			if htons16FromDword(r.RemotePort) == wantDstPort && r.RemoteAddr == wantDst {
				if r.LocalAddr == wantSrc {
					return r.OwningPID, true
				}
				fallbackPID = r.OwningPID
			} else if fallbackPID == 0 && r.LocalAddr == wantSrc {
				fallbackPID = r.OwningPID
			}
		}
		return fallbackPID, fallbackPID != 0
	}

	if srcAddr.Is6() {
		buf, err := getExtendedTable(procGetExtTCPTable, windows.AF_INET6, tcpTableOwnerPIDAll)
		if err != nil || len(buf) < 4 {
			return 0, false
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
		if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
			count = uint32((uintptr(len(buf)) - 4) / rowSize)
		}
		rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		wantSrc := srcAddr.As16()
		wantDst := dstAddr.As16()
		wantSrcPort := src.Port()
		wantDstPort := dst.Port()

		var fallbackPID uint32
		for i := range rows {
			r := &rows[i]
			if htons16FromDword(r.LocalPort) != wantSrcPort {
				continue
			}
			if htons16FromDword(r.RemotePort) == wantDstPort && r.RemoteAddr == wantDst {
				if r.LocalAddr == wantSrc {
					return r.OwningPID, true
				}
				fallbackPID = r.OwningPID
			} else if fallbackPID == 0 && r.LocalAddr == wantSrc {
				fallbackPID = r.OwningPID
			}
		}
		return fallbackPID, fallbackPID != 0
	}
	return 0, false
}

func findUDPPID(src netip.AddrPort) (uint32, bool) {
	srcAddr := src.Addr().Unmap()
	wantPort := src.Port()
	if srcAddr.Is4() {
		buf, err := getExtendedTable(procGetExtUDPTable, windows.AF_INET, udpTableOwnerPID)
		if err != nil || len(buf) < 4 {
			return 0, false
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
			count = uint32((uintptr(len(buf)) - 4) / rowSize)
		}
		rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		wantSrc := srcAddr.As4()
		var zero4 [4]byte
		var wildcardPID uint32
		for i := range rows {
			r := &rows[i]
			if htons16FromDword(r.LocalPort) != wantPort {
				continue
			}
			if r.LocalAddr == wantSrc {
				return r.OwningPID, true
			}
			if r.LocalAddr == zero4 {
				wildcardPID = r.OwningPID
			}
		}
		return wildcardPID, wildcardPID != 0
	}

	if srcAddr.Is6() {
		buf, err := getExtendedTable(procGetExtUDPTable, windows.AF_INET6, udpTableOwnerPID)
		if err != nil || len(buf) < 4 {
			return 0, false
		}
		count := binary.LittleEndian.Uint32(buf[:4])
		rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
		if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
			count = uint32((uintptr(len(buf)) - 4) / rowSize)
		}
		rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		wantSrc := srcAddr.As16()
		var zero16 [16]byte
		var wildcardPID uint32
		for i := range rows {
			r := &rows[i]
			if htons16FromDword(r.LocalPort) != wantPort {
				continue
			}
			if r.LocalAddr == wantSrc {
				return r.OwningPID, true
			}
			if r.LocalAddr == zero16 {
				wildcardPID = r.OwningPID
			}
		}
		return wildcardPID, wildcardPID != 0
	}
	return 0, false
}
