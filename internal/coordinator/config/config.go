// Package config holds Coordinator runtime configuration backed by a thread-safe Singleton.
//
// [SADP: Singleton Pattern]
// [SADP: SRP - Single Responsibility Principle]
// AppConfig is initialized once via sync.Once and shared across the process bootstrap.
// To preserve Dependency Inversion (DIP) and unit-testability, the service layer does NOT
// call config.Get() directly; main.go reads the singleton once and injects values into constructors.
package config

import (
	"sync"
	"time"
)

// AppConfig holds all runtime parameters for the NEXUS Coordinator.
type AppConfig struct {
	Port             int
	DBPath           string
	Strategy         string
	MinReplicas      int
	MaxReplicas      int
	HotThresholds    []int
	SuspectTimeout   time.Duration
	HeartbeatTimeout time.Duration
	MonitorInterval  time.Duration
	GCInterval       time.Duration
	GCGracePeriod    time.Duration
	CacheTTL         time.Duration
	NodeToken        string
	RateLimitRPS     float64
	RateLimitBurst   int
}

// Defaults returns the baseline Coordinator configuration.
func Defaults() AppConfig {
	return AppConfig{
		Port:             8080,
		DBPath:           "./data/coordinator.db",
		Strategy:         "adaptive",
		MinReplicas:      2,
		MaxReplicas:      4,
		HotThresholds:    []int{5, 15, 30},
		SuspectTimeout:   30 * time.Second,
		HeartbeatTimeout: 5 * time.Minute,
		MonitorInterval:  2 * time.Second,
		GCInterval:       2 * time.Minute,
		GCGracePeriod:    15 * time.Minute,
		CacheTTL:         10 * time.Second,
		RateLimitRPS:     500,
		RateLimitBurst:   1000,
	}
}

var (
	once     sync.Once
	instance *AppConfig
)

// [SADP: Singleton Pattern]
// Init initializes the global AppConfig singleton once (first caller wins) and returns it.
func Init(c AppConfig) *AppConfig {
	once.Do(func() {
		cp := c
		if len(c.HotThresholds) > 0 {
			cp.HotThresholds = make([]int, len(c.HotThresholds))
			copy(cp.HotThresholds, c.HotThresholds)
		}
		instance = &cp
	})
	return instance
}

// [SADP: Singleton Pattern]
// Get returns the initialized AppConfig singleton, falling back to Defaults() if Init was not called.
func Get() *AppConfig {
	return Init(Defaults())
}
