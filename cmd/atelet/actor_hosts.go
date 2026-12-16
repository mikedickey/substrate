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
	"sync"

	"go.ate.dev/substrate/internal/resources"
)

// actorHost is the worker an actor was started on and the egress gateway it
// was given.
type actorHost struct {
	ref            resources.ActorRef
	workerPodUID   string
	gatewayAddress string
}

// actorHosts records where each actor started by this atelet runs, by actor
// UID. Run and Restore add an entry before they call the worker, since the
// worker asks atelet about the actor while it starts. Checkpoint and Terminate
// drop it.
//
// The record is in memory, so an atelet restart drops it until each actor's
// next Run or Restore. The zero value is ready to use.
type actorHosts struct {
	mu    sync.Mutex
	hosts map[string]actorHost
}

func (h *actorHosts) set(actorUID string, host actorHost) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts == nil {
		h.hosts = map[string]actorHost{}
	}
	h.hosts[actorUID] = host
}

func (h *actorHosts) remove(actorUID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.hosts, actorUID)
}

func (h *actorHosts) get(actorUID string) (actorHost, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	host, ok := h.hosts[actorUID]
	return host, ok
}
