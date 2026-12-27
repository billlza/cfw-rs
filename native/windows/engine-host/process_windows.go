package main

import (
	"path/filepath"
	"reflect"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/windows"
)

// The pinned router constructs one rule per entry in order and exposes the
// live slice via Rules(). Extend only the single positive process predicates
// emitted by the profile projection. Keep the original action and lifecycle.
func bindProcessRules(router adapter.Router, route *option.RouteOptions) bool {
	if route == nil {
		return true
	}
	rules := router.Rules()
	if len(rules) != len(route.Rules) {
		return false
	}
	for i, config := range route.Rules {
		if config.Type != C.RuleTypeDefault || config.DefaultOptions.Action != C.RuleActionTypeRoute {
			continue
		}
		raw := config.DefaultOptions.RawDefaultRule
		var value string
		switch {
		case len(raw.ProcessPath) == 1 && reflect.DeepEqual(raw, option.RawDefaultRule{ProcessPath: raw.ProcessPath}):
			value = raw.ProcessPath[0]
		case len(raw.ProcessName) == 1 && reflect.DeepEqual(raw, option.RawDefaultRule{ProcessName: raw.ProcessName}):
			value = raw.ProcessName[0]
		default:
			continue
		}
		extended := &processRule{Rule: rules[i], value: value, nameOnly: len(raw.ProcessName) == 1}
		rules[i] = extended
		if router.Rules()[i] != extended {
			return false
		}
	}
	return true
}

type processRule struct {
	adapter.Rule
	value    string
	nameOnly bool
}

func (r *processRule) Match(metadata *adapter.InboundContext) bool {
	if r.Rule.Match(metadata) {
		return true
	}
	if metadata.ProcessInfo == nil {
		return false
	}
	image := metadata.ProcessInfo.ProcessPath
	// Never try to open a path supplied by a profile in isolation. Resolve
	// both spellings beneath the running image's local volume. UNC, device
	// paths, remote drives and unavailable files retain literal matching.
	if len(image) < 4 || image[1:3] != ":\\" || !filepath.IsAbs(image) {
		return false
	}
	candidate := r.value
	if r.nameOnly {
		dir, name := filepath.Split(image)
		if !strings.EqualFold(name, candidate) {
			return false
		}
		candidate = dir + candidate
	}
	if len(candidate) < 4 || candidate[1:3] != ":\\" || !strings.EqualFold(image, candidate) || strings.ContainsRune(image[3:], ':') {
		return false
	}
	root, err := windows.UTF16PtrFromString(image[:3])
	if err != nil {
		return false
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
		return sameImageUnderRoot(image[:3], image[3:], candidate[3:])
	}
	return false
}
