package services

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/relay/relay/internal/core/domain"
)

var (
	ErrOIDCProviderNotFound = errors.New("oidc provider not configured")
	ErrOIDCInvalidState     = errors.New("invalid or expired oidc state")
)

type OIDCProviderConfig struct {
	Name         string
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
}

type oidcDiscoveryDoc struct {
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type oidcPendingState struct {
	Provider     string
	CodeVerifier string
	RedirectURI  string
	ExpiresAt    time.Time
}

type OIDCUserInfo struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	Name          string `json:"name"`
}

type OIDCService struct {
	mu             sync.RWMutex
	providers      map[string]OIDCProviderConfig
	discoveryCache map[string]oidcDiscoveryDoc
	pendingStates  map[string]oidcPendingState
	client         *http.Client
	redirectURL    string
}

func NewOIDCService(providers []OIDCProviderConfig, postLoginRedirectURL string) *OIDCService {
	pMap := make(map[string]OIDCProviderConfig, len(providers))
	for _, p := range providers {
		name := strings.ToLower(strings.TrimSpace(p.Name))
		if name == "" || p.Issuer == "" || p.ClientID == "" {
			continue
		}
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"openid", "email", "profile"}
		}
		p.Name = name
		p.Issuer = strings.TrimRight(p.Issuer, "/")
		pMap[name] = p
	}
	return &OIDCService{
		providers:      pMap,
		discoveryCache: make(map[string]oidcDiscoveryDoc),
		pendingStates:  make(map[string]oidcPendingState),
		client:         &http.Client{Timeout: 10 * time.Second},
		redirectURL:    strings.TrimSpace(postLoginRedirectURL),
	}
}

// NewOIDCServiceFromEnv loads OIDC providers from environment variables:
//   - Google preset: RELAY_OIDC_GOOGLE_CLIENT_ID, RELAY_OIDC_GOOGLE_CLIENT_SECRET
//   - Generic OIDC:  RELAY_OIDC_ISSUER, RELAY_OIDC_CLIENT_ID, RELAY_OIDC_CLIENT_SECRET, RELAY_OIDC_PROVIDER_NAME
//   - Post-login UI redirect: RELAY_OIDC_REDIRECT_URL
func NewOIDCServiceFromEnv() *OIDCService {
	var providers []OIDCProviderConfig

	if cid := os.Getenv("RELAY_OIDC_GOOGLE_CLIENT_ID"); cid != "" {
		providers = append(providers, OIDCProviderConfig{
			Name:         "google",
			Issuer:       "https://accounts.google.com",
			ClientID:     cid,
			ClientSecret: os.Getenv("RELAY_OIDC_GOOGLE_CLIENT_SECRET"),
			Scopes:       []string{"openid", "email", "profile"},
		})
	}

	if issuer := os.Getenv("RELAY_OIDC_ISSUER"); issuer != "" {
		name := os.Getenv("RELAY_OIDC_PROVIDER_NAME")
		if name == "" {
			name = "oidc"
		}
		providers = append(providers, OIDCProviderConfig{
			Name:         name,
			Issuer:       issuer,
			ClientID:     os.Getenv("RELAY_OIDC_CLIENT_ID"),
			ClientSecret: os.Getenv("RELAY_OIDC_CLIENT_SECRET"),
			Scopes:       []string{"openid", "email", "profile"},
		})
	}

	return NewOIDCService(providers, os.Getenv("RELAY_OIDC_REDIRECT_URL"))
}

func (s *OIDCService) PostLoginRedirectURL() string {
	return s.redirectURL
}

func (s *OIDCService) ListProviders() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0, len(s.providers))
	for name := range s.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s *OIDCService) discover(ctx context.Context, cfg OIDCProviderConfig) (oidcDiscoveryDoc, error) {
	s.mu.RLock()
	if doc, ok := s.discoveryCache[cfg.Name]; ok {
		s.mu.RUnlock()
		return doc, nil
	}
	s.mu.RUnlock()

	discoveryURL := cfg.Issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery returned status %d", resp.StatusCode)
	}

	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.UserinfoEndpoint == "" {
		return oidcDiscoveryDoc{}, fmt.Errorf("incomplete oidc discovery document")
	}

	s.mu.Lock()
	s.discoveryCache[cfg.Name] = doc
	s.mu.Unlock()
	return doc, nil
}

// BeginAuth builds the authorization URL with PKCE (S256) and returns (authURL, state, error).
func (s *OIDCService) BeginAuth(ctx context.Context, providerName, redirectURI string) (string, string, error) {
	providerName = strings.ToLower(strings.TrimSpace(providerName))
	s.mu.RLock()
	cfg, ok := s.providers[providerName]
	s.mu.RUnlock()
	if !ok {
		return "", "", ErrOIDCProviderNotFound
	}

	doc, err := s.discover(ctx, cfg)
	if err != nil {
		return "", "", err
	}

	state, err := domain.GenerateSecureToken(32)
	if err != nil {
		return "", "", err
	}
	verifier, err := domain.GenerateSecureToken(32)
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	now := time.Now().UTC()
	s.mu.Lock()
	for k, v := range s.pendingStates {
		if now.After(v.ExpiresAt) {
			delete(s.pendingStates, k)
		}
	}
	s.pendingStates[state] = oidcPendingState{
		Provider:     providerName,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		ExpiresAt:    now.Add(10 * time.Minute),
	}
	s.mu.Unlock()

	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", "", err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()

	return authURL.String(), state, nil
}

// ExchangeAndFetchUser verifies the state, exchanges the authorization code using PKCE,
// and fetches the user's verified email/name from the provider's userinfo endpoint.
func (s *OIDCService) ExchangeAndFetchUser(ctx context.Context, providerName, state, code string) (*OIDCUserInfo, error) {
	providerName = strings.ToLower(strings.TrimSpace(providerName))
	if state == "" || code == "" {
		return nil, ErrOIDCInvalidState
	}

	s.mu.Lock()
	pending, ok := s.pendingStates[state]
	if ok {
		delete(s.pendingStates, state) // one-time use
	}
	cfg, cfgOK := s.providers[providerName]
	s.mu.Unlock()

	if !cfgOK {
		return nil, ErrOIDCProviderNotFound
	}
	if !ok || pending.Provider != providerName || time.Now().UTC().After(pending.ExpiresAt) {
		return nil, ErrOIDCInvalidState
	}

	doc, err := s.discover(ctx, cfg)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", pending.RedirectURI)
	form.Set("client_id", cfg.ClientID)
	if cfg.ClientSecret != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}
	form.Set("code_verifier", pending.CodeVerifier)

	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("Accept", "application/json")

	tokenResp, err := s.client.Do(tokenReq)
	if err != nil {
		return nil, fmt.Errorf("oidc token exchange: %w", err)
	}
	defer tokenResp.Body.Close()

	if tokenResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc token endpoint returned status %d", tokenResp.StatusCode)
	}

	var tokenPayload struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 1<<20)).Decode(&tokenPayload); err != nil {
		return nil, fmt.Errorf("decode oidc token: %w", err)
	}
	if tokenPayload.AccessToken == "" {
		return nil, fmt.Errorf("oidc token response missing access_token")
	}

	uiReq, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	uiReq.Header.Set("Authorization", "Bearer "+tokenPayload.AccessToken)
	uiReq.Header.Set("Accept", "application/json")

	uiResp, err := s.client.Do(uiReq)
	if err != nil {
		return nil, fmt.Errorf("oidc userinfo: %w", err)
	}
	defer uiResp.Body.Close()

	if uiResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc userinfo returned status %d", uiResp.StatusCode)
	}

	var info OIDCUserInfo
	if err := json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode oidc userinfo: %w", err)
	}
	if strings.TrimSpace(info.Email) == "" {
		return nil, fmt.Errorf("oidc userinfo did not return an email address")
	}
	if info.EmailVerified != nil && !*info.EmailVerified {
		return nil, fmt.Errorf("oidc account email is not verified")
	}

	return &info, nil
}
