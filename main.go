package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"socks5/config"
	"socks5/logutil"
	"socks5/server"
)

func main() {
	cfg, err := config.Parse()
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	// Setup daily rotating logger
	logWriter, err := logutil.SetupLogging(cfg.LogDir)
	if err != nil {
		log.Fatalf("Log setup error: %v", err)
	}

	if cfg.LogDir != "" {
		log.Printf("Log directory: %s (daily rotation, 30-day retention)", cfg.LogDir)
	}

	srv := server.New(cfg)

	// Graceful shutdown on SIGINT/SIGTERM
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		log.Println("Shutting down...")
		logWriter.Close()
		os.Exit(0)
	}()

	if err := srv.Run(); err != nil {
		log.Printf("Server error: %v", err)
		logWriter.Close()
		os.Exit(1)
	}
}
