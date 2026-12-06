package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aerostone/webtmux/internal/config"
	"github.com/aerostone/webtmux/internal/logger"
	"github.com/aerostone/webtmux/internal/server"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	// Initialize logger
	logLevel := logger.ParseLevel(cfg.LogLevel)
	if cfg.LogLevel == "" {
		logLevel = logger.LevelInfo
	}
	maxAge := cfg.LogMaxAgeDays
	if maxAge <= 0 {
		maxAge = 3
	}
	if err := logger.Init(cfg.LogDir, logLevel, maxAge); err != nil {
		fmt.Fprintf(os.Stderr, "logger init error: %v\n", err)
		os.Exit(1)
	}
	logger.Infof("log level=%s dir=%s max_age=%d days", cfg.LogLevel, logger.LogDir(), maxAge)

	var tlsConfig *tls.Config
	if cfg.TLSEnabled {
		tlsConfig, err = server.TLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSClientCAFile, cfg.TLSClientAuth)
		if err != nil {
			logger.Fatalf("TLS configuration error: %v", err)
		}
	}
	srv, err := server.NewChecked(cfg)
	if err != nil {
		logger.Fatalf("relay configuration error: %v", err)
	}
	srv.TLSConfig = tlsConfig
	stopContext, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-stopContext.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			logger.Warnf("server shutdown: %v", err)
		}
	}()

	if cfg.TLSEnabled {
		logger.Infof("webtmux listening on %s (TLS) cert=%s", cfg.ListenAddr, cfg.TLSCertFile)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("server error: %v", err)
		}
	} else {
		logger.Infof("webtmux listening on %s (no TLS)", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("server error: %v", err)
		}
	}
	<-shutdownDone
}
