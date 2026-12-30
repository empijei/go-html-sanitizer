package mpool

import "sync"

type MapPool[K comparable, V any] struct {
	p *sync.Pool
}

func New[K comparable, V any]() MapPool[K, V] {
	return MapPool[K, V]{p: &sync.Pool{
		New: func() any {
			return map[K]V{}
		},
	}}
}

const maxPooledMapSize = 64

// Get returns a cleared map from the pool. Call Put when finished.
func (m MapPool[K, V]) Get() map[K]V {
	nm := m.p.Get().(map[K]V) //nolint: errcheck,forcetypeassert // Enforced by generics
	clear(nm)
	return nm
}

// Put clears nm and returns it to the pool unless it exceeds maxPooledMapSize.
func (m MapPool[K, V]) Put(nm map[K]V) {
	if len(nm) > maxPooledMapSize {
		return
	}
	clear(nm)
	m.p.Put(nm)
}
