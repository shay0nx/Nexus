// Package middleware provides stackable HTTP middleware for the Coordinator.
//
// [SADP: Decorator] (planned) Wraps http.Handler in a composable chain:
// Logging -> Auth/Token -> RateLimit.
package middleware

import "net/http"

// Middleware decorates an http.Handler with cross-cutting behavior.
type Middleware func(http.Handler) http.Handler
