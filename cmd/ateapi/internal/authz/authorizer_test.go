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

package authz

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"go.ate.dev/substrate/internal/principal"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestContextualTuples(t *testing.T) {
	parentGlobal := func(atespace string) *openfgav1.TupleKey {
		return &openfgav1.TupleKey{User: GlobalRootObject, Relation: "parent_global", Object: atespace}
	}
	parentAtespace := func(atespace, object string) *openfgav1.TupleKey {
		return &openfgav1.TupleKey{User: atespace, Relation: "parent_atespace", Object: object}
	}

	tests := []struct {
		name   string
		object string
		want   []*openfgav1.TupleKey
	}{
		{
			name:   "global has no parent",
			object: GlobalRootObject,
			want:   nil,
		},
		{
			name:   "atespace",
			object: AtespaceObject("team-a"),
			want:   []*openfgav1.TupleKey{parentGlobal("atespace:team-a")},
		},
		{
			name:   "worker",
			object: WorkerObject("w-1"),
			want:   []*openfgav1.TupleKey{parentGlobal("worker:w-1")},
		},
		{
			name:   "csi driver",
			object: CSIDriverObject("csi-nfs"),
			want:   []*openfgav1.TupleKey{parentGlobal("csi_driver:csi-nfs")},
		},
		{
			name:   "external volume class",
			object: ExternalVolumeClassObject("nfs-gold"),
			want:   []*openfgav1.TupleKey{parentGlobal("external_volume_class:nfs-gold")},
		},
		{
			name:   "actor",
			object: ActorObject("team-a", "runner"),
			want: []*openfgav1.TupleKey{
				parentAtespace("atespace:team-a", "actor:team-a/runner"),
				parentGlobal("atespace:team-a"),
			},
		},
		{
			name:   "actor template",
			object: ActorTemplateObject("shared", "tmpl"),
			want: []*openfgav1.TupleKey{
				parentAtespace("atespace:shared", "actor_template:shared/tmpl"),
				parentGlobal("atespace:shared"),
			},
		},
		{
			name:   "external volume",
			object: ExternalVolumeObject("team-a", "ctx"),
			want: []*openfgav1.TupleKey{
				parentAtespace("atespace:team-a", "external_volume:team-a/ctx"),
				parentGlobal("atespace:team-a"),
			},
		},
		{
			name:   "parent of an escaped actor is the atespace's own object",
			object: ActorObject("a/b", "c"),
			want: []*openfgav1.TupleKey{
				parentAtespace(AtespaceObject("a/b"), ActorObject("a/b", "c")),
				parentGlobal(AtespaceObject("a/b")),
			},
		},
		{
			name:   "actor without an atespace separator has no parent",
			object: "actor:runner",
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := contextualTuples(tc.object)
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("contextualTuples(%q) mismatch (-want +got):\n%s", tc.object, diff)
			}
		})
	}
}

func TestSystemGrantsTrustSeparation(t *testing.T) {
	system := testSystemPrincipals()
	parsed, err := parseSystemPrincipals(system)
	if err != nil {
		t.Fatalf("parseSystemPrincipals() error = %v", err)
	}
	a := &Authorizer{systemPrincipals: parsed}

	tests := []struct {
		name      string
		principal principal.PrincipalInfo
		want      []*openfgav1.TupleKey
	}{
		{
			name: "pod-identity controller receives controller role",
			principal: principal.PrincipalInfo{
				ID:          system.ControllerSPIFFEID,
				Kind:        principal.KindMTLS,
				TrustSource: principal.TrustSourcePodIdentity,
			},
			want: []*openfgav1.TupleKey{{
				User:     formatUser(system.ControllerSPIFFEID),
				Relation: RoleController,
				Object:   GlobalRootObject,
			}},
		},
		{
			name: "pod-identity api-server-sidecar receives api_server_sidecar role",
			principal: principal.PrincipalInfo{
				ID:          system.APIServerSidecarSPIFFEID,
				Kind:        principal.KindMTLS,
				TrustSource: principal.TrustSourcePodIdentity,
			},
			want: []*openfgav1.TupleKey{{
				User:     formatUser(system.APIServerSidecarSPIFFEID),
				Relation: RoleAPIServerSidecar,
				Object:   GlobalRootObject,
			}},
		},
		{
			name: "extra-client CA claiming controller receives no system role",
			principal: principal.PrincipalInfo{
				ID:          system.ControllerSPIFFEID,
				Kind:        principal.KindMTLS,
				TrustSource: principal.TrustSourceExtraClient,
			},
			want: nil,
		},
		{
			name: "extra-client CA claiming api-server-sidecar receives no system role",
			principal: principal.PrincipalInfo{
				ID:          system.APIServerSidecarSPIFFEID,
				Kind:        principal.KindMTLS,
				TrustSource: principal.TrustSourceExtraClient,
			},
			want: nil,
		},
		{
			name: "mTLS with empty trust source fails closed",
			principal: principal.PrincipalInfo{
				ID:   system.ControllerSPIFFEID,
				Kind: principal.KindMTLS,
			},
			want: nil,
		},
		{
			name: "JWT claiming controller receives no system role",
			principal: principal.PrincipalInfo{
				ID:   system.ControllerSPIFFEID,
				Kind: principal.KindJWT,
			},
			want: nil,
		},
		{
			name: "pod-identity non-system principal receives no system role",
			principal: principal.PrincipalInfo{
				ID:          "spiffe://cluster.local/ns/default/sa/brain",
				Kind:        principal.KindMTLS,
				TrustSource: principal.TrustSourcePodIdentity,
			},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := a.systemGrants(tc.principal, formatUser(tc.principal.ID))
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("systemGrants(%+v) mismatch (-want +got):\n%s", tc.principal, diff)
			}
		})
	}
}
