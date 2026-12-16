// Copyright 2026 The Agent Substrate Authors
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

package main

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/utils/lru"

	"go.ate.dev/substrate/api/ateapi/v1"
	"go.ate.dev/substrate/internal/objectstoreplugin/actorauthz"
)

// actorRef identifies the actor a transfer is for, as atelet's RPCs carry it.
type actorRef struct {
	atespace, name, uid string
}

const (
	// workerActorJWTRefreshMargin is the least remaining life a cached JWT is used
	// with. The JWT only has to be valid when the node plugin exchanges it,
	// not for the duration of a transfer.
	workerActorJWTRefreshMargin = 5 * time.Minute
	// workerActorJWTCacheSize bounds the per-actor cache. A miss costs one mint,
	// never correctness.
	workerActorJWTCacheSize = 10_000
)

type cachedWorkerActorJWT struct {
	jwt    string
	expiry time.Time
}

// workerActorJWTKey is a cache entry's key. The audience is part of it so a JWT
// minted for one relying party is never served for another.
type workerActorJWTKey struct {
	actorUID, audience string
}

// workerActorJWTs mints worker-for-actor JWTs through ate-api-server and caches
// them per actor UID and audience. The node plugin trades one for storage
// credentials scoped to the actor, so atelet sends one with every snapshot
// transfer.
type workerActorJWTs struct {
	workers ateapi.WorkerServiceClient
	now     func() time.Time
	cache   *lru.Cache
}

func newWorkerActorJWTs(workers ateapi.WorkerServiceClient) *workerActorJWTs {
	return &workerActorJWTs{workers: workers, now: time.Now, cache: lru.New(workerActorJWTCacheSize)}
}

// mint returns a JWT for the actor with the given audience. The cache serves it
// while more than minRemaining of its life is left, otherwise ate-api-server
// mints a new one. Errors are ate-api-server's, as it gave them.
func (j *workerActorJWTs) mint(ctx context.Context, actor actorRef, audience string, minRemaining time.Duration) (cachedWorkerActorJWT, error) {
	key := workerActorJWTKey{actorUID: actor.uid, audience: audience}
	if v, ok := j.cache.Get(key); ok {
		if c := v.(cachedWorkerActorJWT); c.expiry.Sub(j.now()) > minRemaining {
			return c, nil
		}
	}
	resp, err := j.workers.MintWorkerActorJwt(ctx, &ateapi.MintWorkerActorJwtRequest{
		Actor:     &ateapi.ObjectRef{Atespace: actor.atespace, Name: actor.name},
		ActorUid:  actor.uid,
		Audiences: []string{audience},
	})
	if err != nil {
		return cachedWorkerActorJWT{}, err
	}
	if resp.GetActorJwt() == "" {
		return cachedWorkerActorJWT{}, status.Errorf(codes.Internal, "ate-api-server minted an empty actor JWT for %s/%s", actor.atespace, actor.name)
	}
	c := cachedWorkerActorJWT{jwt: resp.GetActorJwt(), expiry: resp.GetExpireTime().AsTime()}
	j.cache.Add(key, c)
	return c, nil
}

// get returns the JWT a snapshot transfer for the actor carries. A mint
// failure comes back as a gRPC status with the code a plugin failure would
// carry, so the transfer helpers handle both the same way:
//   - Unavailable: ate-api-server could not be reached. Kept, so the callers
//     that retry a transfer do.
//   - FailedPrecondition: the actor is not this node's to transfer for, which
//     the mint reports as NotFound or Aborted. Renamed because callers read
//     NotFound from a transfer as a missing snapshot object.
//   - Internal: anything else, including an empty JWT in the response.
func (j *workerActorJWTs) get(ctx context.Context, actor actorRef) (string, error) {
	c, err := j.mint(ctx, actor, actorauthz.Audience, workerActorJWTRefreshMargin)
	switch status.Code(err) {
	case codes.OK:
		return c.jwt, nil
	case codes.Unavailable:
		return "", status.Errorf(codes.Unavailable, "while minting the actor JWT for %s/%s: %s", actor.atespace, actor.name, status.Convert(err).Message())
	case codes.NotFound, codes.Aborted:
		return "", status.Errorf(codes.FailedPrecondition, "actor %s/%s cannot be transferred from this node: %s", actor.atespace, actor.name, status.Convert(err).Message())
	default:
		return "", status.Errorf(codes.Internal, "while minting the actor JWT for %s/%s: %s", actor.atespace, actor.name, status.Convert(err).Message())
	}
}

// workerActorJWT is the JWT a transfer for actor carries.
func (s *Atelet) workerActorJWT(ctx context.Context, actor actorRef) (string, error) {
	if s.workerActorJWTs == nil {
		return "", status.Error(codes.Internal, "actor JWT source is not configured")
	}
	return s.workerActorJWTs.get(ctx, actor)
}
