package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func seedChoices(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	cache := cachefile.New(ctx, logger, option.CacheFileOptions{Enabled: true, Path: path, CacheID: "profile"})
	if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	for tag, choice := range map[string]string{"Test": "Node", "Other": "Blue"} {
		if err := cache.StoreSelected(tag, choice); err != nil {
			t.Fatal(err)
		}
		if got := cache.LoadSelected(tag); got != choice {
			t.Fatalf("seed %s: %s", tag, got)
		}
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
}

// A loopback HTTP outbound terminates CONNECT locally so even an incorrect
// route succeeds with a distinct response body.
func choiceProxy(t *testing.T, tag string) int {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("unexpected method %s", r.Method)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			t.Error(err)
			return
		}
		req, err := http.ReadRequest(rw.Reader)
		if err != nil {
			t.Error(err)
			return
		}
		defer req.Body.Close()
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(tag), tag); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port
}

func checkFirstRoute(t *testing.T, port int, url, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
			continue
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		if err := req.WriteProxy(conn); err != nil {
			t.Fatal(err)
		}
		reply, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		body, err := io.ReadAll(io.LimitReader(reply.Body, 64))
		if err != nil || reply.StatusCode != 200 || string(body) != want {
			t.Errorf("route: got HTTP %d via %q (%v), want %s", reply.StatusCode, body, err, want)
		}
		return
	}
}

func TestProjectedSelectionWinsAtFirstListenerAndAfterRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing-cache.db")
	seedChoices(t, path)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "DIRECT") }))
	defer origin.Close()
	node, safe, blue := choiceProxy(t, "Node"), choiceProxy(t, "Safe"), choiceProxy(t, "Blue")
	for _, choice := range []string{"Safe", "DIRECT"} {
		port := freePort(t)
		config := json.RawMessage(fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[%s],
   "outbounds":[{"type":"direct","tag":"DIRECT"},
    {"type":"http","tag":"Node","server":"127.0.0.1","server_port":%d},
    {"type":"http","tag":"Safe","server":"127.0.0.1","server_port":%d},
    {"type":"http","tag":"Blue","server":"127.0.0.1","server_port":%d},
    {"type":"selector","tag":"Test","outbounds":["Node","Safe","DIRECT"],"default":%q},
    {"type":"selector","tag":"Other","outbounds":["Node","Blue"]}],
   "route":{"final":"Test","rules":[{"port":12345,"action":"route","outbound":"Other"}]},
   "experimental":{"cache_file":{"enabled":true,"path":%q,"cache_id":"profile"}}}`,
			mixedInbound(proxyInboundTag, port), node, safe, blue, choice, path))
		for attempt := range 3 {
			t.Run(fmt.Sprintf("%s/%d", choice, attempt), func(t *testing.T) {
				input := messages(t, hello(),
					request{Protocol: protocol, Session: testSession, ID: 2, Op: "start", Digest: testDigest, Config: config})
				stop := messages(t, request{Protocol: protocol, Session: testSession, ID: 3, Op: "stop", Digest: testDigest})
				reader, writer := net.Pipe()
				defer reader.Close()
				if err := reader.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
					t.Fatal(err)
				}
				done := make(chan int, 1)
				go func() { defer writer.Close(); done <- run(io.MultiReader(bytes.NewReader(input), writer), writer) }()
				readState := func(want string) {
					var size uint32
					if err := binary.Read(reader, binary.LittleEndian, &size); err != nil || size > 4096 {
						t.Fatalf("bad frame %d: %v", size, err)
					}
					var value response
					if err := json.NewDecoder(io.LimitReader(reader, int64(size))).Decode(&value); err != nil || value.Error != "" || value.State != want {
						t.Fatalf("expected %s, got %+v: %v", want, value, err)
					}
				}
				readState("idle")
				// The unbuffered pipe blocks the running receipt. Neither the desktop
				// nor a controller can repair a stale selection before this request.
				checkFirstRoute(t, port, origin.URL, choice)
				readState("running")
				checkFirstRoute(t, port, origin.URL, choice)
				checkFirstRoute(t, port, "http://127.0.0.1:12345/", "Blue")
				if _, err := reader.Write(stop); err != nil {
					t.Fatal(err)
				}
				readState("stopped")
				if code := <-done; code != 0 {
					t.Fatalf("exit %d", code)
				}
			})
		}
	}
}

// A cached, still-present member cannot make an invalid projection ready.
func TestCachedMemberCannotMaskInvalidDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing-cache.db")
	seedChoices(t, path)
	port := freePort(t)
	config := json.RawMessage(fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[%s],
   "outbounds":[{"type":"direct","tag":"Node"},{"type":"selector","tag":"Test","outbounds":["Node"],"default":"missing"}],
   "route":{"final":"Test"},
   "experimental":{"cache_file":{"enabled":true,"path":%q,"cache_id":"profile"}}}`, mixedInbound(proxyInboundTag, port), path))
	input := messages(t, hello(), request{Protocol: protocol, Session: testSession, ID: 2, Op: "start", Digest: testDigest, Config: config})
	var output bytes.Buffer
	code := run(bytes.NewReader(input), &output)
	replies := responses(t, output.Bytes())
	if code != 2 || len(replies) != 2 || replies[1].State != "idle" || replies[1].Error != "start_failed" {
		t.Fatalf("invalid default admitted: exit %d replies %+v", code, replies)
	}
}
