package storage

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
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

func TestS3SigV4TestVector(t *testing.T) {
	store, err := NewS3Store(S3Config{
		Endpoint:  "https://examplebucket.s3.amazonaws.com",
		Bucket:    "examplebucket",
		Region:    "us-east-1",
		AccessKey: "AKIAIOSFODNN7EXAMPLE",
		SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	fixedTime := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	store.signRequest(req, "/test.txt", emptyPayloadSHA256, fixedTime)

	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4"
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("SigV4 Authorization mismatch:\ngot:  %s\nwant: %s", got, wantAuth)
	}
}

func TestS3EndpointPathPrefixAndSizeLimit(t *testing.T) {
	var seenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:      srv.URL + "/s3",
		Bucket:        "relay-files",
		Region:        "us-east-1",
		AccessKey:     "AKIA_TEST",
		SecretKey:     "SECRET_TEST",
		MaxObjectSize: 8,
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}

	targetURL, canonicalURI, err := store.objectURL("files/a.bin")
	if err != nil {
		t.Fatalf("objectURL: %v", err)
	}
	if canonicalURI != "/s3/relay-files/files/a.bin" {
		t.Fatalf("expected canonicalURI with /s3 prefix, got %q", canonicalURI)
	}
	if !strings.HasSuffix(targetURL, "/s3/relay-files/files/a.bin") {
		t.Fatalf("unexpected targetURL %q", targetURL)
	}

	ctx := context.Background()
	if err := store.PutObject(ctx, "files/small.bin", strings.NewReader("12345678")); err != nil {
		t.Fatalf("expected 8-byte upload to succeed, got %v", err)
	}
	if seenPath != "/s3/relay-files/files/small.bin" {
		t.Fatalf("expected server path /s3/relay-files/files/small.bin, got %q", seenPath)
	}

	err = store.PutObject(ctx, "files/too-big.bin", strings.NewReader("123456789"))
	if !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("expected ErrObjectTooLarge for 9-byte upload, got %v", err)
	}
}
