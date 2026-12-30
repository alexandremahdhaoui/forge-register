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

package httpadapter_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/alexandremahdhaoui/forge-register/internal/adapter/httpadapter"
)

const (
	smallLimit = 500 * time.Millisecond
	largeLimit = time.Minute
)

type server struct {
	address string
	asked   atomic.Int32
	silent  atomic.Bool
}

func newServer(t *testing.T, answer http.HandlerFunc) *server {
	t.Helper()

	s := &server{}
	s.silent.Store(true)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked.Add(1)

		if s.silent.Load() {
			answer(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	s.address = upstream.URL

	return s
}

func neverAnswers(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

func ask(t *testing.T, client *http.Client, address string) error {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	require.NoError(t, err)

	res, err := client.Do(req)
	if err != nil {
		return err
	}

	_, err = io.ReadAll(res.Body)
	require.NoError(t, res.Body.Close())

	return err
}

func TestARequestToASilentServerEndsAndNamesTheLimit(t *testing.T) {
	t.Parallel()

	err := ask(t, httpadapter.NewClient(smallLimit, 3), newServer(t, neverAnswers).address)
	require.ErrorContains(t, err, "no complete answer within 500ms")
}

func TestAnAnswerThatStopsInTheMiddleEndsAndNamesTheLimit(t *testing.T) {
	t.Parallel()

	half := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "half")
		_ = http.NewResponseController(w).Flush()
		neverAnswers(w, r)
	})
	client := httpadapter.NewClient(smallLimit, 2)

	for range 2 {
		require.ErrorContains(t, ask(t, client, half.address), "no complete answer within 500ms")
	}

	require.ErrorContains(t, ask(t, client, half.address), "gave no answer 2 times in a row")
	require.EqualValues(t, 2, half.asked.Load())
}

func TestNobodyAsksAServerAgainAfterTheLastAllowedSilence(t *testing.T) {
	t.Parallel()

	silent := newServer(t, neverAnswers)
	client := httpadapter.NewClient(smallLimit, 3)

	for range 10 {
		require.Error(t, ask(t, client, silent.address))
	}

	require.EqualValues(t, 3, silent.asked.Load())
}

func TestASilentServerNeverStopsTheRequestsToAnotherServer(t *testing.T) {
	t.Parallel()

	silent, healthy := newServer(t, neverAnswers), newServer(t, neverAnswers)
	healthy.silent.Store(false)

	client := httpadapter.NewClient(smallLimit, 1)

	require.Error(t, ask(t, client, silent.address))
	require.NoError(t, ask(t, client, healthy.address))
}

func TestOneAnswerForgetsTheFailuresBeforeIt(t *testing.T) {
	t.Parallel()

	upstream := newServer(t, neverAnswers)
	client := httpadapter.NewClient(smallLimit, 2)

	for range 3 {
		upstream.silent.Store(true)
		require.Error(t, ask(t, client, upstream.address))

		upstream.silent.Store(false)
		require.NoError(t, ask(t, client, upstream.address))
	}

	require.EqualValues(t, 6, upstream.asked.Load())
}

func TestAServerThatRefusesTheConnectionKeepsItsOwnReason(t *testing.T) {
	t.Parallel()

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	require.ErrorContains(t, ask(t, httpadapter.NewClient(largeLimit, 3), closed.URL), "connection refused")
}
