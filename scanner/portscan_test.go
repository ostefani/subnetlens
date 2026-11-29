// Copyright (c) 2026 Olha Stefanishyna. MIT License.

package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ostefani/subnetlens/models"
)

func TestReadHTTPServerHeaderHandlesSegmentedResponse(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		defer serverConn.Close()

		buf := make([]byte, 256)
		n, err := serverConn.Read(buf)
		if err != nil {
			errCh <- fmt.Errorf("read request: %w", err)
			return
		}
		if got := string(buf[:n]); !strings.Contains(got, "HEAD / HTTP/1.0") {
			errCh <- fmt.Errorf("unexpected request %q", got)
			return
		}

		for _, chunk := range []string{
			"HTTP/1.1 200 OK\r\nSer",
			"ver: nginx\r\nContent-Length: 0\r\n\r\n",
		} {
			if _, err := serverConn.Write([]byte(chunk)); err != nil {
				errCh <- fmt.Errorf("write response chunk: %w", err)
				return
			}
		}
	}()

	got := readHTTPServerHeader(clientConn, "192.0.2.10", "192.0.2.10:80", 500*time.Millisecond)
	if got != "nginx" {
		t.Fatalf("expected server header nginx, got %q", got)
	}

	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestScanPortsRetainsAllClosedResults(t *testing.T) {
	// Reserve an ephemeral local port, then close it so the TCP probe is refused.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	host := models.NewHost("127.0.0.1")
	ScanPorts(context.Background(), host, models.ScanOptions{Ports: []int{port}, Timeout: time.Second}, newScanRuntime(nil, nil, nil))
	snapshot := host.Snapshot()
	if len(snapshot.Ports) != 1 || snapshot.Ports[0].Number != port {
		t.Fatalf("scan must retain its port result: %+v", snapshot.Ports)
	}
	if snapshot.Ports[0].State == models.PortOpen {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), time.Second)
		if err == nil {
			conn.Close()
			t.Skip("confirmed another listener on the freed ephemeral port")
		}
		t.Fatalf("scanner reported an open port, but verification failed: %v", err)
	}
	if len(snapshot.OpenPorts()) != 0 || snapshot.Ports[0].State != models.PortClosed {
		t.Fatalf("all-closed scan must retain its result: %+v", snapshot.Ports)
	}
}
