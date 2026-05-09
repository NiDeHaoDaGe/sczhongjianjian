package proxy

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"xboard-middleware/internal/config"
)

// Backend represents a single Xboard upstream.
type Backend struct {
	URL     *url.URL
	Weight  int
	healthy atomic.Bool
}

func (b *Backend) Healthy() bool { return b.healthy.Load() }

// Balancer picks a healthy backend using weighted round-robin.
type Balancer struct {
	backends []*Backend

	mu     sync.Mutex
	cursor int
	tick   int

	httpClient *http.Client

	checkPath     string
	checkInterval time.Duration
	checkTimeout  time.Duration
}

func NewBalancer(cfg *config.Config) (*Balancer, error) {
	bs := make([]*Backend, 0, len(cfg.BackendURLs))
	for _, item := range cfg.BackendURLs {
		u, err := url.Parse(item.URL)
		if err != nil {
			return nil, err
		}
		b := &Backend{URL: u, Weight: item.Weight}
		// Optimistically mark healthy until first check fails.
		b.healthy.Store(true)
		bs = append(bs, b)
	}

	bal := &Balancer{
		backends:      bs,
		httpClient:    &http.Client{Timeout: cfg.HealthCheckTimeout},
		checkPath:     cfg.HealthCheckPath,
		checkInterval: cfg.HealthCheckInterval,
		checkTimeout:  cfg.HealthCheckTimeout,
	}
	return bal, nil
}

// Pick returns the next healthy backend using weighted round-robin.
// Falls back to any backend (even unhealthy) if all are marked down,
// so a momentary check failure doesn't take the whole service offline.
func (b *Balancer) Pick() *Backend {
	b.mu.Lock()
	defer b.mu.Unlock()

	n := len(b.backends)
	if n == 0 {
		return nil
	}

	// Build expanded slice respecting weights, but only healthy entries.
	for tries := 0; tries < n; tries++ {
		bk := b.backends[b.cursor%n]
		b.tick++
		// Move cursor when we've consumed `weight` ticks for the current backend.
		if b.tick >= bk.Weight {
			b.tick = 0
			b.cursor = (b.cursor + 1) % n
		}
		if bk.Healthy() {
			return bk
		}
	}
	// All down — return the next one anyway.
	bk := b.backends[b.cursor%n]
	b.cursor = (b.cursor + 1) % n
	return bk
}

func (b *Balancer) Backends() []*Backend { return b.backends }

// StartHealthChecks runs a background loop pinging each backend.
func (b *Balancer) StartHealthChecks(ctx context.Context) {
	if b.checkInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(b.checkInterval)
		defer ticker.Stop()
		// First check immediately on startup.
		b.checkAll(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				b.checkAll(ctx)
			}
		}
	}()
}

func (b *Balancer) checkAll(ctx context.Context) {
	for _, bk := range b.backends {
		bk := bk
		go b.checkOne(ctx, bk)
	}
}

func (b *Balancer) checkOne(ctx context.Context, bk *Backend) {
	target := *bk.URL
	target.Path = b.checkPath
	rctx, cancel := context.WithTimeout(ctx, b.checkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return
	}
	resp, err := b.httpClient.Do(req)
	prev := bk.Healthy()
	if err != nil {
		bk.healthy.Store(false)
		if prev {
			log.Printf("[health] backend %s is DOWN: %v", bk.URL, err)
		}
		return
	}
	defer resp.Body.Close()
	// Anything in 2xx/3xx counts as alive; 5xx is down. 4xx means the path
	// itself is wrong on this backend, but the backend is up — count alive.
	healthy := resp.StatusCode < 500
	bk.healthy.Store(healthy)
	if healthy != prev {
		state := "UP"
		if !healthy {
			state = "DOWN"
		}
		log.Printf("[health] backend %s is %s (HTTP %d)", bk.URL, state, resp.StatusCode)
	}
}
