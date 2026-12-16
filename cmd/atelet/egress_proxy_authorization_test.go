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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.ate.dev/substrate/internal/objectstoreplugin/actorauthz"
	"go.ate.dev/substrate/internal/proto/ateletpb"
	"go.ate.dev/substrate/internal/resources"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	egressTestPod     = "pod-a"
	egressTestGateway = "egress.ate-system.svc:443"
)

// egressProxyServer is a workerSupportServer with the flag set and testActor
// running on egressTestPod behind egressTestGateway.
func egressProxyServer(minter *fakeJWTMinter) *workerSupportServer {
	s := &workerSupportServer{
		egressProxyAuthorization: true,
		actorHosts:               &actorHosts{},
		jwts:                     newWorkerActorJWTs(minter),
	}
	s.actorHosts.set(testActor.uid, actorHost{
		ref:            resources.ActorRef{Atespace: testActor.atespace, Name: testActor.name},
		workerPodUID:   egressTestPod,
		gatewayAddress: egressTestGateway,
	})
	return s
}

func egressProxyRequest() *ateletpb.GetEgressProxyAuthorizationRequest {
	return &ateletpb.GetEgressProxyAuthorizationRequest{ActorAtespace: testActor.atespace, ActorName: testActor.name, ActorUid: testActor.uid}
}

func TestGetEgressProxyAuthorization(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	minter := &fakeJWTMinter{jwt: "egress-jwt", expiry: expiry}
	s := egressProxyServer(minter)

	resp, err := s.GetEgressProxyAuthorization(workerContext(t, egressTestPod), egressProxyRequest())
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetEnabled() || resp.GetToken() != "egress-jwt" || !resp.GetExpireTime().AsTime().Equal(expiry) {
		t.Errorf("response = %v, want enabled egress-jwt expiring %v", resp, expiry)
	}
	if len(minter.got) != 1 {
		t.Fatalf("minted %d times, want 1", len(minter.got))
	}
	got := minter.got[0]
	if got.GetActor().GetAtespace() != testActor.atespace || got.GetActor().GetName() != testActor.name || got.GetActorUid() != testActor.uid {
		t.Errorf("mint names %v uid=%s", got.GetActor(), got.GetActorUid())
	}
	if want := []string{"egress-gateway://egress.ate-system.svc"}; len(got.GetAudiences()) != 1 || got.GetAudiences()[0] != want[0] {
		t.Errorf("audiences = %v, want %v", got.GetAudiences(), want)
	}
}

func TestGetEgressProxyAuthorizationRefusals(t *testing.T) {
	validUID := testActor.uid
	for _, tc := range []struct {
		name string
		// ctx is the caller's context; nil means worker egressTestPod.
		unauthenticated bool
		worker          string
		mutate          func(*workerSupportServer, *ateletpb.GetEgressProxyAuthorizationRequest)
		wantCode        codes.Code
		wantEnabled     bool
	}{
		{name: "flag off", mutate: func(s *workerSupportServer, _ *ateletpb.GetEgressProxyAuthorizationRequest) {
			s.egressProxyAuthorization = false
		}, wantCode: codes.OK},
		{name: "unauthenticated", unauthenticated: true, wantCode: codes.Unauthenticated},
		{name: "invalid request", mutate: func(_ *workerSupportServer, r *ateletpb.GetEgressProxyAuthorizationRequest) {
			r.ActorUid = "not-a-uuid"
		}, wantCode: codes.InvalidArgument},
		{name: "another worker on the node", worker: "pod-b", wantCode: codes.NotFound},
		{name: "unknown actor", mutate: func(_ *workerSupportServer, r *ateletpb.GetEgressProxyAuthorizationRequest) {
			r.ActorUid = "11111111-2222-4333-8444-555555555555"
		}, wantCode: codes.NotFound},
		{name: "another actor's name", mutate: func(_ *workerSupportServer, r *ateletpb.GetEgressProxyAuthorizationRequest) {
			r.ActorName = "other"
		}, wantCode: codes.NotFound},
		{name: "actor no longer hosted", mutate: func(s *workerSupportServer, _ *ateletpb.GetEgressProxyAuthorizationRequest) {
			s.actorHosts.remove(validUID)
		}, wantCode: codes.NotFound},
		{name: "no egress gateway", mutate: func(s *workerSupportServer, _ *ateletpb.GetEgressProxyAuthorizationRequest) {
			s.actorHosts.set(validUID, actorHost{ref: resources.ActorRef{Atespace: testActor.atespace, Name: testActor.name}, workerPodUID: egressTestPod})
		}, wantCode: codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			minter := &fakeJWTMinter{jwt: "egress-jwt", expiry: time.Now().Add(time.Hour)}
			s := egressProxyServer(minter)
			req := egressProxyRequest()
			if tc.mutate != nil {
				tc.mutate(s, req)
			}
			ctx := context.Background()
			if !tc.unauthenticated {
				pod := egressTestPod
				if tc.worker != "" {
					pod = tc.worker
				}
				ctx = workerContext(t, pod)
			}
			resp, err := s.GetEgressProxyAuthorization(ctx, req)
			if status.Code(err) != tc.wantCode {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tc.wantCode)
			}
			if err == nil && (resp.GetEnabled() || resp.GetToken() != "") {
				t.Errorf("response = %v, want disabled and empty", resp)
			}
			if len(minter.got) != 0 {
				t.Errorf("ate-api-server was called %d times, want 0", len(minter.got))
			}
		})
	}
}

func TestEgressGatewayAudience(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    string
		wantErr bool
	}{
		{address: "egress.ate-system.svc:443", want: "egress-gateway://egress.ate-system.svc"},
		{address: "Egress.Example.COM:8443", want: "egress-gateway://egress.example.com"},
		{address: "10.0.0.7:443", want: "egress-gateway://10.0.0.7"},
		{address: "[2001:DB8::1]:443", want: "egress-gateway://[2001:db8::1]"},
		{address: "egress.ate-system.svc", wantErr: true},
		{address: ":443", wantErr: true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			got, err := egressGatewayAudience(tc.address)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("egressGatewayAudience(%q) = %q, %v; want %q, error=%v", tc.address, got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// Snapshot transfers and egress share the cache but not its entries.
func TestWorkerActorJWTCacheKeepsAudiencesApart(t *testing.T) {
	minter := &fakeJWTMinter{jwt: "jwt", expiry: time.Now().Add(time.Hour)}
	j := newWorkerActorJWTs(minter)

	if _, err := j.get(t.Context(), testActor); err != nil {
		t.Fatal(err)
	}
	if _, err := j.mint(t.Context(), testActor, "egress-gateway://egress.example", egressProxyJWTMinRemaining); err != nil {
		t.Fatal(err)
	}
	// Each is now served from its own entry.
	if _, err := j.get(t.Context(), testActor); err != nil {
		t.Fatal(err)
	}
	if _, err := j.mint(t.Context(), testActor, "egress-gateway://egress.example", egressProxyJWTMinRemaining); err != nil {
		t.Fatal(err)
	}
	if len(minter.got) != 2 {
		t.Fatalf("minted %d times, want 2", len(minter.got))
	}
	if got := minter.got[0].GetAudiences(); len(got) != 1 || got[0] != actorauthz.Audience {
		t.Errorf("first mint audiences = %v, want the snapshot exchange's", got)
	}
	if got := minter.got[1].GetAudiences(); len(got) != 1 || got[0] != "egress-gateway://egress.example" {
		t.Errorf("second mint audiences = %v, want the gateway's", got)
	}
}

// atunnel asks again at half of the token's life, and must get a new one.
func TestEgressProxyAuthorizationIsRefreshedAtHalfLife(t *testing.T) {
	now := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
	clock := now
	minter := &fakeJWTMinter{jwt: "jwt-1", expiry: now.Add(time.Hour)}
	s := egressProxyServer(minter)
	s.jwts.now = func() time.Time { return clock }
	ctx := workerContext(t, egressTestPod)

	ask := func() string {
		t.Helper()
		resp, err := s.GetEgressProxyAuthorization(ctx, egressProxyRequest())
		if err != nil {
			t.Fatal(err)
		}
		return resp.GetToken()
	}
	if got := ask(); got != "jwt-1" {
		t.Fatalf("first token = %q", got)
	}
	clock = now.Add(5 * time.Minute)
	if got := ask(); got != "jwt-1" || len(minter.got) != 1 {
		t.Fatalf("a request soon after = %q after %d mints, want the cached token", got, len(minter.got))
	}
	clock = now.Add(30 * time.Minute)
	minter.jwt, minter.expiry = "jwt-2", clock.Add(time.Hour)
	if got := ask(); got != "jwt-2" {
		t.Fatalf("token at half-life = %q, want a new mint", got)
	}
}

func TestGetEgressProxyAuthorizationPassesMintErrorsThrough(t *testing.T) {
	for _, code := range []codes.Code{codes.NotFound, codes.Aborted, codes.Unavailable, codes.PermissionDenied} {
		t.Run(code.String(), func(t *testing.T) {
			s := egressProxyServer(&fakeJWTMinter{err: status.Error(code, "from ate-api-server")})
			_, err := s.GetEgressProxyAuthorization(workerContext(t, egressTestPod), egressProxyRequest())
			if status.Code(err) != code {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, code)
			}
		})
	}
}

func TestGetEgressProxyAuthorizationDoesNotLogTheToken(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	s := egressProxyServer(&fakeJWTMinter{jwt: "secret-token-value", expiry: time.Now().Add(time.Hour)})
	if _, err := s.GetEgressProxyAuthorization(workerContext(t, egressTestPod), egressProxyRequest()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "Issued egress proxy authorization") {
		t.Fatalf("no log of the mint: %q", logs.String())
	}
	if strings.Contains(logs.String(), "secret-token-value") {
		t.Errorf("the token was logged: %s", logs.String())
	}
}
