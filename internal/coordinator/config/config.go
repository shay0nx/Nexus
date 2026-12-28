// Package config holds Coordinator application configuration.
//
// [SADP: SRP - Single Responsibility Principle] (planned) Isolates configuration loading and validation from business logic.
// [SADP: Singleton] (planned) Will expose a single shared Config instance initialized once via sync.Once.
package config

// Config holds runtime settings for the Coordinator.
type Config struct{}
