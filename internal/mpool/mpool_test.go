package mpool

import (
	"sync"
	"testing"
)

func TestMapPool_ReuseAndClear(t *testing.T) {
	t.Parallel()
	p := New[string, int]()

	m := p.Get()
	if len(m) != 0 {
		t.Fatalf("expected empty map from Get, got %v", m)
	}
	m["a"] = 1
	m["b"] = 2
	p.Put(m)

	// Re-acquired map must be empty even if it is the same backing map.
	m2 := p.Get()
	if len(m2) != 0 {
		t.Fatalf("expected cleared map from Get, got %v", m2)
	}
	p.Put(m2)
}

func TestMapPool_DiscardsOversizedMaps(t *testing.T) {
	t.Parallel()
	p := New[int, struct{}]()

	big := make(map[int]struct{}, maxPooledMapSize+1)
	for i := range maxPooledMapSize + 1 {
		big[i] = struct{}{}
	}
	p.Put(big)

	got := p.Get()
	if len(got) != 0 {
		t.Fatalf("expected empty map after oversized Put, got len=%d", len(got))
	}
	// Oversized map is discarded rather than returned to the pool.
	if len(big) != maxPooledMapSize+1 {
		t.Fatalf("expected discarded oversized map to be left untouched, got len=%d", len(big))
	}
	p.Put(got)
}

func TestMapPool_Concurrent(t *testing.T) {
	t.Parallel()
	p := New[int, int]()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				m := p.Get()
				if len(m) != 0 {
					t.Errorf("goroutine %d got non-empty map (len=%d)", id, len(m))
				}
				m[i] = id
				p.Put(m)
			}
		}(g)
	}
	wg.Wait()
}
