package main

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	seen   time.Time
}

type tokenBucketLimiter struct {
	mu       sync.Mutex
	rate     float64
	burst    float64
	buckets  map[string]bucket
	lastTrim time.Time
}

func newTokenBucketLimiter(rate, burst int) *tokenBucketLimiter {
	return &tokenBucketLimiter{rate: float64(rate), burst: float64(burst), buckets: make(map[string]bucket)}
}

func (limiter *tokenBucketLimiter) allow(key string, now time.Time) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	state, exists := limiter.buckets[key]
	if !exists {
		state = bucket{tokens: limiter.burst, seen: now}
	}
	state.tokens = min(limiter.burst, state.tokens+now.Sub(state.seen).Seconds()*limiter.rate)
	state.seen = now
	if state.tokens < 1 {
		limiter.buckets[key] = state
		return false
	}
	state.tokens--
	limiter.buckets[key] = state
	if now.Sub(limiter.lastTrim) > 10*time.Minute {
		// Cap absoluto: se o mapa cresceu demais (DDoS), trim mais agressivamente
		if len(limiter.buckets) > maxBucketEntries {
			for candidate := range limiter.buckets {
				delete(limiter.buckets, candidate)
				if len(limiter.buckets) <= maxBucketEntries/2 {
					break
				}
			}
		} else {
			for candidate, value := range limiter.buckets {
				if now.Sub(value.seen) > 15*time.Minute {
					delete(limiter.buckets, candidate)
				}
			}
		}
		limiter.lastTrim = now
	}
	return true
}

func clientKey(request *http.Request) string {
	// Só confia em X-Forwarded-For quando o IP conectado é um proxy confiável.
	// Isso previne bypass de rate limiting por spoofing de header.
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		host = request.RemoteAddr
	}
	if forwarded := request.Header.Get("X-Forwarded-For"); forwarded != "" && isTrustedProxy(host) {
		return strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	return host
}

// isTrustedProxy verifica se o IP de conexão é um proxy conhecido.
// Em produção, substituir por lista configurável via YAML/env.
func isTrustedProxy(ip string) bool {
	// localhost e redes privadas são proxies locais legítimos
	if ip == "127.0.0.1" || ip == "::1" || ip == "localhost" {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	// 10.x, 172.16-31.x, 192.168.x
	return parsed.IsPrivate()
}

// maxBucketEntries limita o crescimento do mapa de buckets sob DDoS.
const maxBucketEntries = 100_000

func min(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}
