package config

import (
	"flag"
	"fmt"
)

// Config holds all configuration for the SOCKS5 server.
type Config struct {
	// Server settings
	ListenAddr string
	UDPPort    int  // 0 = per-association ephemeral port
	UDPOnly    bool // reject TCP CONNECT; keep TCP control connections
	Username   string
	Password   string

	// Upstream proxy settings (optional)
	UpstreamType string // "socks5" or "http"
	UpstreamAddr string // host:port
	UpstreamUser string
	UpstreamPass string

	// Logging
	LogDir string // directory for daily log files (empty = stdout only)

	// Performance tuning
	BufferSize int // copy buffer in bytes
}

// Parse parses command-line flags and returns a validated Config.
func Parse() (*Config, error) {
	cfg := &Config{}

	flag.StringVar(&cfg.ListenAddr, "listen", ":1080", "SOCKS5 server listen address")
	flag.IntVar(&cfg.UDPPort, "udp-port", 0, "Shared UDP relay port (0 = random port per association)")
	flag.BoolVar(&cfg.UDPOnly, "udp-only", false, "Allow only UDP ASSOCIATE; reject TCP CONNECT")
	flag.StringVar(&cfg.Username, "user", "", "SOCKS5 username for client authentication")
	flag.StringVar(&cfg.Password, "pass", "", "SOCKS5 password for client authentication")
	flag.StringVar(&cfg.UpstreamType, "upstream-type", "", "Upstream proxy type: socks5 or http")
	flag.StringVar(&cfg.UpstreamAddr, "upstream-addr", "", "Upstream proxy address (host:port)")
	flag.StringVar(&cfg.UpstreamUser, "upstream-user", "", "Upstream proxy username (optional)")
	flag.StringVar(&cfg.UpstreamPass, "upstream-pass", "", "Upstream proxy password (optional)")
	flag.StringVar(&cfg.LogDir, "log-dir", "logs", "Directory for daily log files (use empty string to disable file logging)")
	flag.IntVar(&cfg.BufferSize, "buffer", 65536, "Copy buffer size in bytes (default 64KB)")
	flag.Parse()
	if cfg.UDPPort < 0 || cfg.UDPPort > 65535 {
		return nil, fmt.Errorf("--udp-port must be between 0 and 65535")
	}

	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("--user and --pass are required for client authentication")
	}

	if cfg.UpstreamType != "" && cfg.UpstreamType != "socks5" && cfg.UpstreamType != "http" {
		return nil, fmt.Errorf("--upstream-type must be 'socks5' or 'http', got %q", cfg.UpstreamType)
	}

	if cfg.UpstreamAddr != "" && cfg.UpstreamType == "" {
		return nil, fmt.Errorf("--upstream-type must be specified when --upstream-addr is set")
	}

	if cfg.UpstreamType != "" && cfg.UpstreamAddr == "" {
		return nil, fmt.Errorf("--upstream-addr is required when --upstream-type is set")
	}

	if cfg.BufferSize < 4096 {
		return nil, fmt.Errorf("--buffer must be at least 4096")
	}

	return cfg, nil
}

// HasUpstream returns true if an upstream proxy is configured.
func (c *Config) HasUpstream() bool {
	return c.UpstreamType != "" && c.UpstreamAddr != ""
}
