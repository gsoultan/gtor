// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Command gtor-check runs gtor against the live Tor network and reports each
// step: bootstrap from a fallback directory, consensus verification,
// microdescriptor download, guard selection, a three-hop circuit and an
// HTTPS request through an exit. Run it on a machine with direct Internet
// access:
//
//	go run ./cmd/gtor-check
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gsoultan/gtor"
	"github.com/gsoultan/gtor/dir"
)

func main() {
	url := flag.String("url", "https://check.torproject.org/api/ip", "HTTPS URL to fetch through Tor")
	dataDir := flag.String("data", "", "state directory (default: a fresh temporary one)")
	timeout := flag.Duration("timeout", 5*time.Minute, "overall timeout")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if *dataDir == "" {
		d, err := os.MkdirTemp("", "gtor-check-")
		if err != nil {
			fail(err)
		}
		defer os.RemoveAll(d)
		*dataDir = d
	}
	if err := run(ctx, *dataDir, *url); err != nil {
		fail(err)
	}
	fmt.Println("PASS: all live checks succeeded")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "FAIL:", err)
	os.Exit(1)
}

func step(name string, start time.Time) {
	fmt.Printf("ok   %-56s %6.2fs\n", name, time.Since(start).Seconds())
}

func run(ctx context.Context, dataDir, rawURL string) error {
	c, err := gtor.New(gtor.Config{DataDir: dataDir})
	if err != nil {
		return err
	}
	defer c.Close()

	t := time.Now()
	if err := c.Bootstrap(ctx); err != nil {
		return err
	}
	nd := c.NetDir()
	step("bootstrap: consensus verified, microdescriptors fetched", t)
	fmt.Printf("     consensus valid-after %s; %d usable relays of %d listed; trusted authorities: %d\n",
		nd.Consensus.ValidAfter.Format(time.RFC3339), len(nd.Relays), len(nd.Consensus.Routers), len(dir.Authorities))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	t = time.Now()
	conn, err := c.Dial(ctx, "tcp", host+":"+port)
	if err != nil {
		return fmt.Errorf("circuit and stream to %s: %w", host, err)
	}
	defer conn.Close()
	step("3-hop circuit built and stream opened to "+host, t)

	t = time.Now()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	tc := tls.Client(conn, &tls.Config{ServerName: host})
	if err := tc.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS through Tor: %w", err)
	}
	req.Header.Set("Connection", "close")
	if err := req.Write(tc); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	step(fmt.Sprintf("HTTPS through the exit (HTTP %d)", resp.StatusCode), t)
	fmt.Printf("     response: %s\n", strings.TrimSpace(string(body)))
	return nil
}
