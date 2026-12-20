// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

import (
	"context"

	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/bypass"
)

func attachProcessBypass(ctx context.Context, logf logger.Logf, sys *tsd.System, onlyNetstack bool) {
	if onlyNetstack {
		return
	}
	tundev, ok := sys.Tun.GetOK()
	if !ok || tundev == nil {
		return
	}
	netMon, ok := sys.NetMon.GetOK()
	if !ok || netMon == nil {
		return
	}
	br, err := bypass.New(ctx, logf, tundev, netMon)
	if err != nil {
		logf("bypass: failed to initialize Windows process split-tunnel router: %v", err)
		return
	}
	tundev.PreFilterPacketOutboundToWireGuardBypassIntercept = br.InterceptOutbound
	go func() {
		<-ctx.Done()
		br.Close()
	}()
}
