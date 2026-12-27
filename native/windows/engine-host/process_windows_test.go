package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
)

// Both exits and the fallback return HTTP 200. Verify which receiver got
// the request, including priority over a later literal name match.
func TestProcessSelectionAtLoopback(t *testing.T) {
	image, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(image)
	if name == strings.ToUpper(name) {
		t.Fatal("need a mixed-case executable spelling")
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "fallback") }))
	defer origin.Close()
	a, b := choiceProxy(t, "path"), choiceProxy(t, "name")
	for _, test := range []struct{ path, name, want string }{
		{strings.ToUpper(image), name, "path"},
		{image + ".other", strings.ToUpper(name), "name"},
		{image + ".other", name + ".other", "fallback"},
	} {
		t.Run(test.want, func(t *testing.T) {
			port := freePort(t)
			config := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[%s],
                "outbounds":[{"type":"direct","tag":"fallback"},
                  {"type":"http","tag":"path","server":"127.0.0.1","server_port":%d},
                  {"type":"http","tag":"name","server":"127.0.0.1","server_port":%d}],
                "route":{"final":"fallback","rules":[
                  {"process_path":%q,"action":"route","outbound":"path"},
                  {"process_name":%q,"action":"route","outbound":"name"}]}}`,
				mixedInbound("loopback", port), a, b, test.path, test.name)
			options := parsedOptions(t, config)
			instance, err := box.New(box.Options{Context: include.Context(context.Background()), Options: options})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := instance.Close(); err != nil {
					t.Error(err)
				}
			}()
			if !bindProcessRules(instance.Router(), options.Route) {
				t.Fatal("cannot bind process rules")
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			checkFirstRoute(t, port, origin.URL, test.want)
		})
	}
}
