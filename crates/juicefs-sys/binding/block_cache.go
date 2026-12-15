package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"

	"github.com/juicedata/juicefs/pkg/meta"
	"github.com/juicedata/juicefs/pkg/object"
	"golang.org/x/sync/singleflight"
)

func cacheScope(f meta.Format) string {
	hash := sha256.Sum256([]byte(f.UUID + "\x00" + f.Storage + "\x00" + f.Bucket))
	id := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, f.UUID)
	return fmt.Sprintf("%s-%x", id, hash[:8])
}

type cachedObjectStorage struct {
	object.ObjectStorage
	scope string // NUL terminated for callbacks
	cache *cacheCallbacks
	loads singleflight.Group
}

func (s *cachedObjectStorage) Shutdown() { object.Shutdown(s.ObjectStorage) }

func (s *cachedObjectStorage) Get(ctx context.Context, key string, off, limit int64, getters ...object.AttrGetter) (io.ReadCloser, error) {
	if !strings.HasPrefix(key, "chunks/") || off < 0 {
		return s.ObjectStorage.Get(ctx, key, off, limit, getters...)
	}
	if hit := s.cache.get(s.scope, key, off, limit); hit != nil {
		return hit, nil
	}
	// JuiceFS chunk objects are immutable. Share the full download even when
	// concurrent callers want disjoint ranges.
	result, err, _ := s.loads.Do(key, func() (any, error) {
		r, err := s.ObjectStorage.Get(ctx, key, 0, -1, getters...)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		data, err := io.ReadAll(r)
		if err == nil {
			s.cache.put(s.scope, key, data)
		}
		return data, err
	})
	if err != nil {
		return nil, err
	}
	data := result.([]byte)
	data = data[min(off, int64(len(data))):]
	if limit >= 0 && limit < int64(len(data)) {
		data = data[:limit]
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *cachedObjectStorage) Put(ctx context.Context, key string, in io.Reader, getters ...object.AttrGetter) error {
	if !strings.HasPrefix(key, "chunks/") {
		return s.ObjectStorage.Put(ctx, key, in, getters...)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	if err = s.ObjectStorage.Put(ctx, key, bytes.NewReader(data), getters...); err != nil {
		return err
	}
	s.cache.put(s.scope, key, data)
	return nil
}

func (s *cachedObjectStorage) Delete(ctx context.Context, key string, getters ...object.AttrGetter) error {
	err := s.ObjectStorage.Delete(ctx, key, getters...)
	if err == nil && strings.HasPrefix(key, "chunks/") {
		s.cache.delete(s.scope, key)
	}
	return err
}
