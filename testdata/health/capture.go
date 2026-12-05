// The request heads of two clients probing `dedensd`'s health listener (D222), as they come on the wire:
// kubelet.http, kubelet's HTTP prober, and curl.http, `curl -fsS`. Run from this directory: `go run capture.go`.
// Never edit the saved files by hand.
//
// kubelet's prober is rebuilt from Kubernetes v1.36.6: the transport of `NewWithTLSConfig`
// (pkg/probe/http/http.go: no keep-alive, no compression) and the headers of `newProbeRequest`
// (pkg/probe/http/request.go: `User-Agent: kube-probe/<major>.<minor>`, `Accept: */*`), sent by Go's net/http.
// The port in `Host` is the capture's own.
// Tested by `apps/dedensd/src/health.rs` and `apps/dedensd/tests/health.rs`; seeds of the fuzz target `read_probe`.
package main

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"
)

// capture saves to `out` the head of the next request `l` accepts, and answers it.
func capture(l net.Listener, out string, done chan<- struct{}) {
	c, err := l.Accept()
	if err != nil {
		panic(err)
	}
	head := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for !bytes.Contains(head, []byte("\r\n\r\n")) {
		n, err := c.Read(buf)
		if err != nil {
			panic(err)
		}
		head = append(head, buf[:n]...)
	}
	if err := os.WriteFile(out, head, 0o644); err != nil {
		panic(err)
	}
	c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	c.Close()
	done <- struct{}{}
}

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	url := "http://" + l.Addr().String() + "/readyz"
	done := make(chan struct{})

	go capture(l, "kubelet.http", done)
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
	client := &http.Client{Timeout: time.Second, Transport: transport}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		panic(err)
	}
	headers := http.Header{}
	headers.Set("User-Agent", "kube-probe/1.36")
	headers.Set("Accept", "*/*")
	req.Header = headers
	req.Host = headers.Get("Host")
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	resp.Body.Close()
	<-done

	go capture(l, "curl.http", done)
	curl := exec.Command("curl", "-fsS", url)
	curl.Stderr = os.Stderr
	if err := curl.Run(); err != nil {
		panic(err)
	}
	<-done
}
