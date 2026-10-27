package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrPathTraversal = errors.New("invalid storage key: path traversal detected")
)

type ObjectStore interface {
	PutObject(ctx context.Context, key string, r io.Reader) error
	GetObject(ctx context.Context, key string) (io.ReadCloser, error)
	DeleteObject(ctx context.Context, key string) error
}

// LocalDiskStore stores files in a base directory on the local filesystem
type LocalDiskStore struct {
	baseDir string
}

func NewLocalDiskStore(baseDir string) (*LocalDiskStore, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve storage dir: %w", err)
	}
	if err := os.MkdirAll(absBase, 0700); err != nil {
		return nil, fmt.Errorf("create storage dir: %w", err)
	}
	return &LocalDiskStore{baseDir: absBase}, nil
}

func (s *LocalDiskStore) safePath(key string) (string, error) {
	cleanKey := filepath.Clean(key)
	if strings.HasPrefix(cleanKey, "..") || strings.HasPrefix(cleanKey, "/") || strings.HasPrefix(cleanKey, "\\") {
		return "", ErrPathTraversal
	}
	targetPath := filepath.Clean(filepath.Join(s.baseDir, cleanKey))
	if !strings.HasPrefix(targetPath, s.baseDir+string(filepath.Separator)) && targetPath != s.baseDir {
		return "", ErrPathTraversal
	}
	return targetPath, nil
}

func (s *LocalDiskStore) PutObject(ctx context.Context, key string, r io.Reader) error {
	path, err := s.safePath(key)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = io.Copy(f, r)
	return err
}

func (s *LocalDiskStore) GetObject(ctx context.Context, key string) (io.ReadCloser, error) {
	path, err := s.safePath(key)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

func (s *LocalDiskStore) DeleteObject(ctx context.Context, key string) error {
	path, err := s.safePath(key)
	if err != nil {
		return err
	}
	return os.Remove(path)
}
