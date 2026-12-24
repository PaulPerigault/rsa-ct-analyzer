package ct

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

const (
	// slowdownFactor multiplies the delay between requests after a 429 or a Retry-After.
	slowdownFactor = 2
	// minSlowInterval is the smallest delay applied once the log asked to slow down.
	minSlowInterval = 100 * time.Millisecond
	// minRecoveryInterval is the delay under which an unlimited client stops waiting.
	minRecoveryInterval = 10 * time.Millisecond
	// maxSlowInterval bounds the delay, unless the rate ceiling is already slower.
	maxSlowInterval = time.Minute
	// recoveryPercent is the share of the delay kept after each successful request.
	recoveryPercent = 90
)

// baseInterval is the delay allowed by the configured ceiling (0 = unlimited).
func (c *Client) baseInterval() time.Duration {
	if c.cfg.RateLimit <= 0 {
		return 0
	}
	return time.Duration(float64(time.Second) / c.cfg.RateLimit)
}

// adapt lowers the rate when the log asks for it and recovers it on success.
// The delay never drops below baseInterval, so the ceiling always holds.
func (c *Client) adapt(status int, h http.Header) {
	c.mu.Lock()
	defer c.mu.Unlock()
	base := c.baseInterval()
	switch {
	case status == http.StatusTooManyRequests || h.Get("Retry-After") != "":
		slower := max(c.interval*slowdownFactor, minSlowInterval)
		c.interval = min(slower, max(maxSlowInterval, base*slowdownFactor))
	case status == http.StatusOK:
		c.interval = max(c.interval*recoveryPercent/100, base)
		if base == 0 && c.interval < minRecoveryInterval {
			c.interval = 0
		}
	}
}

// throttle spaces requests by the current interval.
func (c *Client) throttle(ctx context.Context) error {
	c.mu.Lock()
	next := c.last.Add(c.interval)
	if now := time.Now(); next.Before(now) {
		next = now
	}
	c.last = next
	c.mu.Unlock()
	select {
	case <-time.After(time.Until(next)):
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryAfter reads the header in its two forms: seconds or an HTTP date.
func retryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if secs, err := strconv.Atoi(v); err == nil {
		return time.Duration(secs) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		return time.Until(at)
	}
	return 0
}
