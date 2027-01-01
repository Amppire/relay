package mailer

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"os"
	"strings"

	"github.com/relay/relay/internal/core/ports"
)

type SMTPConfig struct {
	Host     string
	Port     string
	Username string
	Password string
	From     string
}

type SMTPMailer struct {
	cfg SMTPConfig
}

func NewSMTPMailer(cfg SMTPConfig) (*SMTPMailer, error) {
	if cfg.Host == "" || cfg.From == "" {
		return nil, fmt.Errorf("smtp host and from address are required")
	}
	if cfg.Port == "" {
		cfg.Port = "587"
	}
	return &SMTPMailer{cfg: cfg}, nil
}

func sanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return strings.TrimSpace(v)
}

func (m *SMTPMailer) SendVerificationEmail(ctx context.Context, toEmail, userName, verifyURL string) error {
	to := sanitizeHeader(toEmail)
	from := sanitizeHeader(m.cfg.From)
	name := sanitizeHeader(userName)
	if name == "" {
		name = "there"
	}

	subject := "Verify your Relay email address"
	body := fmt.Sprintf("Hi %s,\r\n\r\nPlease verify your Relay email address by opening the link below:\r\n\r\n%s\r\n\r\nThis link expires in 24 hours.\r\n", name, verifyURL)

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from, to, subject, body)

	addr := net.JoinHostPort(m.cfg.Host, m.cfg.Port)
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}

	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}

	if m.cfg.Username != "" {
		auth := smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp mail from: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt to: %w", err)
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp close data: %w", err)
	}
	return client.Quit()
}

// LogMailer is a development fallback mailer that records verification dispatch without sending external SMTP.
type LogMailer struct {
	logger *slog.Logger
}

func NewLogMailer(logger *slog.Logger) *LogMailer {
	return &LogMailer{logger: logger}
}

func (m *LogMailer) SendVerificationEmail(_ context.Context, toEmail, _ string, _ string) error {
	if m.logger != nil {
		// Log only non-secret delivery metadata (never log raw verification tokens)
		m.logger.Info("verification email queued (no SMTP configured)", "to", sanitizeHeader(toEmail))
	}
	return nil
}

// NewMailerFromEnv returns an SMTPMailer when RELAY_SMTP_HOST is set, otherwise a LogMailer.
func NewMailerFromEnv(logger *slog.Logger) ports.Mailer {
	if host := strings.TrimSpace(os.Getenv("RELAY_SMTP_HOST")); host != "" {
		from := strings.TrimSpace(os.Getenv("RELAY_SMTP_FROM"))
		if from == "" {
			from = "noreply@relay.local"
		}
		m, err := NewSMTPMailer(SMTPConfig{
			Host:     host,
			Port:     strings.TrimSpace(os.Getenv("RELAY_SMTP_PORT")),
			Username: os.Getenv("RELAY_SMTP_USER"),
			Password: os.Getenv("RELAY_SMTP_PASS"),
			From:     from,
		})
		if err == nil {
			return m
		}
		if logger != nil {
			logger.Error("invalid SMTP configuration, falling back to log mailer", "err", err)
		}
	}
	return NewLogMailer(logger)
}
