// Copyright © 2026 Gembit Soultan Shirazi. All rights reserved.
//
// This file is part of gtor and is proprietary and confidential. Unauthorized
// copying, modification, distribution, or use of this file, in whole or in
// part, via any medium, is strictly prohibited without the prior written
// permission of the copyright holder.

// Command gtor runs the gtor client as a SOCKS5 proxy, a drop-in for the
// SocksPort of a C tor process:
//
//	gtor -socks 127.0.0.1:9050 -data ~/.gtor
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gsoultan/gtor"
	"github.com/gsoultan/gtor/socks"
)

func main() {
	addr := flag.String("socks", "127.0.0.1:9050", "SOCKS5 listen address")
	data := flag.String("data", "", "data directory for the directory cache and guards (empty: none)")
	timeout := flag.Duration("bootstrap-timeout", 3*time.Minute, "bootstrap timeout")
	flag.Parse()

	c, err := gtor.New(gtor.Config{DataDir: *data})
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	err = c.Bootstrap(ctx)
	cancel()
	if err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	log.Printf("bootstrapped; SOCKS5 on %s", *addr)
	srv := &socks.Server{Dialer: c, Logf: log.Printf}
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		srv.Close()
	}()
	if err := srv.ListenAndServe(*addr); err != nil && err.Error() != "use of closed network connection" {
		log.Print(err)
	}
	c.Close()
}
