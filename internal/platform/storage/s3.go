package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

var (
	ErrObjectTooLarge = errors.New("object exceeds maximum allowed upload size")
)

const (
	defaultMaxObjectSize        int64 = 100 << 20 // 100 MiB
	defaultMaxConcurrentUploads int   = 16
	emptyPayloadSHA256                = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// S3Config configures an S3-compatible object store (AWS S3, Cloudflare R2, MinIO, etc.).
type S3Config struct {
	Endpoint             string // e.g. "https://s3.us-east-1.amazonaws.com" or "http://localhost:9000"
	Bucket               string
	Region               string
	AccessKey            string
	SecretKey            string
	MaxObjectSize        int64 // Max bytes per PutObject (defaults to 100 MiB)
	MaxConcurrentUploads int   // Max concurrent PutObject streams (defaults to 16)
}

// S3Store implements ObjectStore using AWS Signature Version 4 over net/http.
type S3Store struct {
	cfg           S3Config
	origin        string
	endpointPath  string
	maxObjectSize int64
	uploadSem     chan struct{}
	client        *http.Client
}

func NewS3Store(cfg S3Config) (*S3Store, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, fmt.Errorf("s3 endpoint and bucket are required")
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, fmt.Errorf("s3 access key and secret key are required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	u, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid s3 endpoint %q", cfg.Endpoint)
	}

	maxSize := cfg.MaxObjectSize
	if maxSize <= 0 {
		maxSize = defaultMaxObjectSize
	}
	maxConc := cfg.MaxConcurrentUploads
	if maxConc <= 0 {
		maxConc = defaultMaxConcurrentUploads
	}

	origin := fmt.Sprintf("%s://%s", u.Scheme, u.Host)
	endpointPath := strings.TrimRight(u.Path, "/")
	cfg.Endpoint = origin + endpointPath

	return &S3Store{
		cfg:           cfg,
		origin:        origin,
		endpointPath:  endpointPath,
		maxObjectSize: maxSize,
		uploadSem:     make(chan struct{}, maxConc),
		client: &http.Client{
			Timeout: 60 * time.Second,
		},
	}, nil
}

// NewObjectStoreFromEnv returns an S3Store when RELAY_S3_BUCKET is configured,
// otherwise falls back to LocalDiskStore.
func NewObjectStoreFromEnv(localDir string) (ObjectStore, error) {
	if bucket := os.Getenv("RELAY_S3_BUCKET"); bucket != "" {
		return NewS3Store(S3Config{
			Endpoint:  os.Getenv("RELAY_S3_ENDPOINT"),
			Bucket:    bucket,
			Region:    os.Getenv("RELAY_S3_REGION"),
			AccessKey: os.Getenv("RELAY_S3_ACCESS_KEY"),
			SecretKey: os.Getenv("RELAY_S3_SECRET_KEY"),
		})
	}
	return NewLocalDiskStore(localDir)
}

func (s *S3Store) objectURL(key string) (string, string, error) {
	clean := path.Clean("/" + key)
	if strings.Contains(key, "..") || clean == "/" {
		return "", "", ErrPathTraversal
	}
	canonicalURI := s.endpointPath + "/" + s.cfg.Bucket + clean
	return s.origin + canonicalURI, canonicalURI, nil
}

// PutObject streams the upload to a temporary staging file with bounded size and concurrency
// so large or concurrent uploads never buffer full payloads in RAM, then streams the staged file to S3.
func (s *S3Store) PutObject(ctx context.Context, key string, r io.Reader) error {
	targetURL, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return err
	}

	select {
	case s.uploadSem <- struct{}{}:
		defer func() { <-s.uploadSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	tmpFile, err := os.CreateTemp("", "relay-s3-upload-*")
	if err != nil {
		return fmt.Errorf("create staging file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(r, s.maxObjectSize+1))
	if err != nil {
		return fmt.Errorf("stage object payload: %w", err)
	}
	if written > s.maxObjectSize {
		return fmt.Errorf("%w: limit is %d bytes", ErrObjectTooLarge, s.maxObjectSize)
	}

	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind staging file: %w", err)
	}

	payloadHash := hex.EncodeToString(hasher.Sum(nil))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, tmpFile)
	if err != nil {
		return err
	}
	req.ContentLength = written
	req.Header.Set("Content-Type", "application/octet-stream")

	s.signRequest(req, canonicalURI, payloadHash, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 put: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("s3 put failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *S3Store) GetObject(ctx context.Context, key string) (io.ReadCloser, error) {
	targetURL, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}

	s.signRequest(req, canonicalURI, emptyPayloadSHA256, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 get: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("s3 get failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

func (s *S3Store) DeleteObject(ctx context.Context, key string) error {
	targetURL, canonicalURI, err := s.objectURL(key)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL, nil)
	if err != nil {
		return err
	}

	s.signRequest(req, canonicalURI, emptyPayloadSHA256, time.Now().UTC())

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("s3 delete failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// signRequest signs req using AWS Signature Version 4 (AWS4-HMAC-SHA256).
func (s *S3Store) signRequest(req *http.Request, canonicalURI string, payloadHash string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	host := req.URL.Host
	req.Header.Set("Host", host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalRequest := strings.Join([]string{
		req.Method,
		escapeURIPath(canonicalURI),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	signingKey := deriveSigningKey(s.cfg.SecretKey, dateStamp, s.cfg.Region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.cfg.AccessKey, credentialScope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func escapeURIPath(p string) string {
	segments := strings.Split(p, "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}
