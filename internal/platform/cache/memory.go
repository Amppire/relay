package cache

import (
	"context"
	"sync"

	"github.com/relay/relay/internal/core/ports"
)

type MemoryCache struct {
	mu              sync.RWMutex
	items           map[string]*ports.ResolvedRedirect
	invalidationGen uint64
}

func NewMemoryCache() *MemoryCache {
	return &MemoryCache{
		items: make(map[string]*ports.ResolvedRedirect),
	}
}

func (c *MemoryCache) Get(ctx context.Context, key string) (*ports.ResolvedRedirect, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	val, exists := c.items[key]
	return val, exists
}

func (c *MemoryCache) Generation(ctx context.Context, key string) uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.invalidationGen
}

func (c *MemoryCache) Set(ctx context.Context, key string, val *ports.ResolvedRedirect) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[key] = val
}

func (c *MemoryCache) SetIfGeneration(ctx context.Context, key string, val *ports.ResolvedRedirect, expectedGen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.invalidationGen != expectedGen {
		return false
	}
	c.items[key] = val
	return true
}

func (c *MemoryCache) Delete(ctx context.Context, key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidationGen++
	delete(c.items, key)
}

func (c *MemoryCache) Clear(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidationGen++
	c.items = make(map[string]*ports.ResolvedRedirect)
}
