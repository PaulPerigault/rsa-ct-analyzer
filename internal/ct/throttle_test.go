package ct

import (
	"net/http"
	"testing"
	"time"
)

func retryHeader(value string) http.Header {
	h := http.Header{}
	if value != "" {
		h.Set("Retry-After", value)
	}
	return h
}

func TestAdaptLowersAndRecoversWithinCeiling(t *testing.T) {
	cases := []struct {
		name   string
		limit  float64
		base   time.Duration
		status int
		after  string
	}{
		{"429", 5, 200 * time.Millisecond, http.StatusTooManyRequests, ""},
		{"503 with Retry-After", 5, 200 * time.Millisecond, http.StatusServiceUnavailable, "3"},
		{"unlimited", 0, 0, http.StatusTooManyRequests, ""},
		{"ceiling slower than the cap", 0.01, 100 * time.Second, http.StatusTooManyRequests, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(ClientConfig{BaseURL: "http://log.invalid", RateLimit: tc.limit})
			if err != nil {
				t.Fatal(err)
			}
			c.adapt(tc.status, retryHeader(tc.after))
			if c.interval <= tc.base {
				t.Fatalf("interval %s, want above %s", c.interval, tc.base)
			}
			for range 100 {
				c.adapt(http.StatusOK, http.Header{})
				if c.interval < tc.base {
					t.Fatalf("interval %s is faster than the ceiling %s", c.interval, tc.base)
				}
			}
			if c.interval != tc.base {
				t.Errorf("interval %s after recovery, want %s", c.interval, tc.base)
			}
		})
	}
}

func TestAdaptUnlimitedRecoversGradually(t *testing.T) {
	c, err := NewClient(ClientConfig{BaseURL: "http://log.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	c.adapt(http.StatusTooManyRequests, http.Header{})
	c.adapt(http.StatusOK, http.Header{})
	if c.interval == 0 || c.interval >= minSlowInterval {
		t.Errorf("interval %s after one success, want between 0 and %s", c.interval, minSlowInterval)
	}
}

func TestAdaptIsBounded(t *testing.T) {
	c, err := NewClient(ClientConfig{BaseURL: "http://log.invalid", RateLimit: 5})
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		c.adapt(http.StatusTooManyRequests, http.Header{})
	}
	if c.interval != maxSlowInterval {
		t.Errorf("interval %s, want the cap %s", c.interval, maxSlowInterval)
	}
}

func TestRetryAfterForms(t *testing.T) {
	if got := retryAfter(retryHeader("7")); got != 7*time.Second {
		t.Errorf("seconds: %s", got)
	}
	date := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	if got := retryAfter(retryHeader(date)); got < 59*time.Minute || got > time.Hour {
		t.Errorf("date: %s", got)
	}
	if got := retryAfter(retryHeader("soon")); got != 0 {
		t.Errorf("garbage: %s", got)
	}
}
