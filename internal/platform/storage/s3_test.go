package storage

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestS3StorePutGetDeleteAndSigning(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
			t.Errorf("missing or malformed SigV4 Authorization header: %q", auth)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Errorf("missing required SigV4 headers")
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:  srv.URL,
		Bucket:    "relay-files",
		Region:    "us-east-1",
		AccessKey: "AKIA_TEST",
		SecretKey: "SECRET_TEST",
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	ctx := context.Background()

	// Reject traversal keys
	if err := store.PutObject(ctx, "../../etc/passwd", strings.NewReader("nope")); err == nil {
		t.Fatalf("expected path traversal rejection")
	}

	// Put
	if err := store.PutObject(ctx, "files/ws1/obj1.enc", strings.NewReader("encrypted-bytes")); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}

	// Get
	rc, err := store.GetObject(ctx, "files/ws1/obj1.enc")
	if err != nil {
		t.Fatalf("GetObject failed: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "encrypted-bytes" {
		t.Fatalf("expected encrypted-bytes, got %q", string(got))
	}

	// Delete
	if err := store.DeleteObject(ctx, "files/ws1/obj1.enc"); err != nil {
		t.Fatalf("DeleteObject failed: %v", err)
	}

	if _, err := store.GetObject(ctx, "files/ws1/obj1.enc"); err == nil {
		t.Fatalf("expected error after deleting object")
	}
}
