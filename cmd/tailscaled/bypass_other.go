// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"context"

	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

func attachProcessBypass(context.Context, logger.Logf, *tsd.System, bool) {}
