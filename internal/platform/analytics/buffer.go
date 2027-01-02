package analytics

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/ports"
)

type AsyncBuffer struct {
	repo          ports.Repository
	ch            chan domain.AnalyticsEvent
	flushCh       chan chan error
	batchSize     int
	flushInterval time.Duration
	stopCh        chan struct{}
	wg            sync.WaitGroup
	logger        *slog.Logger
}

func NewAsyncBuffer(repo ports.Repository, bufferCap int, batchSize int, flushInterval time.Duration, logger *slog.Logger) *AsyncBuffer {
	if logger == nil {
		logger = slog.Default()
	}
	b := &AsyncBuffer{
		repo:          repo,
		ch:            make(chan domain.AnalyticsEvent, bufferCap),
		flushCh:       make(chan chan error, 16),
		batchSize:     batchSize,
		flushInterval: flushInterval,
		stopCh:        make(chan struct{}),
		logger:        logger,
	}

	b.wg.Add(1)
	go b.worker()

	return b
}

func (b *AsyncBuffer) Enqueue(event domain.AnalyticsEvent) {
	select {
	case b.ch <- event:
	default:
		b.logger.Warn("analytics buffer full, dropping event", "link_id", event.LinkID)
	}
}

func (b *AsyncBuffer) worker() {
	defer b.wg.Done()
	ticker := time.NewTicker(b.flushInterval)
	defer ticker.Stop()

	batch := make([]domain.AnalyticsEvent, 0, b.batchSize)

	flush := func() error {
		// Drain any queued events from the channel before writing
		for {
			select {
			case item := <-b.ch:
				batch = append(batch, item)
			default:
				goto write
			}
		}
	write:
		if len(batch) == 0 {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		err := b.repo.RecordAnalyticsEvents(ctx, batch)
		if err != nil {
			b.logger.Error("failed to record analytics events", "error", err, "count", len(batch))
		}
		batch = make([]domain.AnalyticsEvent, 0, b.batchSize)
		return err
	}

	for {
		select {
		case item := <-b.ch:
			batch = append(batch, item)
			if len(batch) >= b.batchSize {
				_ = flush()
			}
		case done := <-b.flushCh:
			done <- flush()
		case <-ticker.C:
			_ = flush()
		case <-b.stopCh:
			_ = flush()
			return
		}
	}
}

// Flush forces all currently buffered analytics events to be persisted synchronously.
func (b *AsyncBuffer) Flush(ctx context.Context) error {
	done := make(chan error, 1)
	select {
	case b.flushCh <- done:
	case <-b.stopCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *AsyncBuffer) Close() error {
	close(b.stopCh)
	b.wg.Wait()
	return nil
}
