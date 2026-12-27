//go:build !windows

package main

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

func bindProcessRules(adapter.Router, *option.RouteOptions) bool { return true }
