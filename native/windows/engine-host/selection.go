package main

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// The profile projection includes the last valid manual choice as the
// selector's default. The routing database can outlive several projections
// in which caching was disabled. It must not override that default.
type selectionCache struct {
	adapter.CacheFile
	defaults map[string]string
}

func (c *selectionCache) LoadSelected(group string) string {
	cached := c.CacheFile.LoadSelected(group)
	if projected, ok := c.defaults[group]; ok && cached != projected {
		// Let the selector resolve and validate its configured member. An invalid
		// default must fail startup even when the cached member still exists.
		return ""
	}
	return cached
}

// Box.New registers the cache in the per-instance service registry. Selectors
// consult it in Start, before the router and inbounds start. Keep the engine's
// cache lifetime, ID, writes, DNS and rule sets intact.
func bindSelectionDefaults(ctx context.Context, options option.Options) bool {
	if options.Experimental == nil || options.Experimental.CacheFile == nil || !options.Experimental.CacheFile.Enabled {
		return true
	}
	cache := service.FromContext[adapter.CacheFile](ctx)
	if cache == nil || cache.CacheID() != options.Experimental.CacheFile.CacheID {
		return false
	}
	defaults := make(map[string]string)
	for _, outbound := range options.Outbounds {
		if outbound.Type != C.TypeSelector {
			continue
		}
		selector, ok := outbound.Options.(*option.SelectorOutboundOptions)
		if !ok || selector == nil {
			return false
		}
		if selector.Default != "" {
			defaults[outbound.Tag] = selector.Default
		}
	}
	if len(defaults) > 0 {
		service.MustRegister[adapter.CacheFile](ctx, &selectionCache{cache, defaults})
	}
	return true
}
