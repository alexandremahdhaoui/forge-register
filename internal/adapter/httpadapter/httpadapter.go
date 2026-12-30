// Copyright 2026 Alexandre Mahdhaoui
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package httpadapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

type limited struct {
	next                   http.RoundTripper
	timeLimit              time.Duration
	maxConsecutiveFailures int

	mu       sync.Mutex
	failures map[string]int
}

func NewClient(timeLimit time.Duration, maxConsecutiveFailures int) *http.Client {
	return &http.Client{Transport: &limited{
		next:                   http.DefaultTransport,
		timeLimit:              timeLimit,
		maxConsecutiveFailures: maxConsecutiveFailures,
		failures:               map[string]int{},
	}}
}

func (l *limited) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Host

	if l.isGivenUp(host) {
		if req.Body != nil {
			_ = req.Body.Close()
		}

		return nil, fmt.Errorf("%s gave no answer %d times in a row, so nobody asks again in this run",
			host, l.maxConsecutiveFailures)
	}

	ctx, cancel := context.WithTimeoutCause(req.Context(), l.timeLimit,
		fmt.Errorf("no complete answer within %s", l.timeLimit))

	res, err := l.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		err = reasonOf(ctx, err)
		cancel()
		l.countFailure(host)

		return nil, err
	}

	res.Body = &limitedBody{ReadCloser: res.Body, ctx: ctx, cancel: cancel, host: host, limited: l}

	return res, nil
}

func (l *limited) isGivenUp(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.failures[host] >= l.maxConsecutiveFailures
}

func (l *limited) countFailure(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.failures[host]++
}

func (l *limited) forgetFailures(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.failures[host] = 0
}

func reasonOf(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	return err
}

type limitedBody struct {
	io.ReadCloser
	ctx     context.Context
	cancel  context.CancelFunc
	host    string
	limited *limited
	failed  bool
}

func (b *limitedBody) Read(into []byte) (int, error) {
	n, err := b.ReadCloser.Read(into)
	if err == nil || errors.Is(err, io.EOF) {
		return n, err
	}

	if !b.failed {
		b.failed = true
		b.limited.countFailure(b.host)
	}

	return n, reasonOf(b.ctx, err)
}

func (b *limitedBody) Close() error {
	defer b.cancel()

	if !b.failed {
		b.limited.forgetFailures(b.host)
	}

	return b.ReadCloser.Close()
}
