package respell

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const benign = "registry.k8s.io/pause:3.10"

func pod(image string) Object {
	return Object{"apiVersion": "v1", "kind": "Pod", "metadata": Object{"name": "p"},
		"spec": Object{"containers": []any{Object{"name": "app", "image": image, "ports": []any{Object{"containerPort": 80}}}}}}
}

func TestParseImage(t *testing.T) {
	for ref, want := range map[string]string{
		"nginx":                         "docker.io/library/nginx",
		"nginx:1":                       "docker.io/library/nginx:1",
		"bitnami/nginx":                 "docker.io/bitnami/nginx",
		"index.docker.io/library/nginx": "docker.io/library/nginx",
		"localhost/x":                   "localhost/x",
		"localhost:5000/x:v1":           "localhost:5000/x:v1",
		"ghcr.io/a/b:v1@sha256:ab":      "ghcr.io/a/b:v1@sha256:ab",
		"GHCR/x":                        "GHCR/x",
	} {
		if got := ParseImage(ref).String(); got != want {
			t.Errorf("%s: got %s, want %s", ref, got, want)
		}
	}
}

func TestSpellings(t *testing.T) {
	for ref, want := range map[string]map[string]string{
		"ghcr.io/a/b": {"host-upper": "GHCR.IO/a/b", "host-mixed": "Ghcr.io/a/b", "host-port": "ghcr.io:443/a/b",
			"hub-full": "", "hub-index": "", "hub-short": "", "tag-latest": "ghcr.io/a/b:latest"},
		"nginx:latest": {"host-upper": "", "host-mixed": "",
			"host-port": "", "hub-full": "docker.io/library/nginx:latest",
			"hub-index": "index.docker.io/library/nginx:latest", "hub-short": "", "tag-latest": "nginx"},
		"r.example:5000/x:v1": {"host-upper": "R.EXAMPLE:5000/x:v1", "host-mixed": "R.example:5000/x:v1",
			"host-port": "", "hub-full": "", "hub-index": "", "hub-short": "", "tag-latest": ""},
	} {
		for _, s := range spellings(ref) {
			got := s.ref
			if s.skip != "" {
				got = ""
			}
			if got != want[s.id] {
				t.Errorf("%s %s: got %q, want %q", ref, s.id, got, want[s.id])
			}
		}
	}
}

// policy is a webhook that refuses images from bad.example or privileged
// containers. Each knob is one mistake.
type policy struct {
	caseSensitive bool // compares the host as written
	keepsPort     bool // does not drop :443
	noInit        bool // reads spec.containers and ephemeralContainers only
	noSidecar     bool // skips an init container with restartPolicy Always
	noEphemeral   bool
	privileged    bool // refuses privileged containers instead of an image
	refuseInit    bool // refuses any Pod with an init container
	refuseAll     bool
	firstOnly     bool // reads only the first entry of spec.containers
	status        int
}

func (p policy) refuses(c map[string]any) bool {
	if p.privileged {
		sc, _ := c["securityContext"].(map[string]any)
		return sc["privileged"] == true
	}
	host, _, _ := strings.Cut(c["image"].(string), "/")
	if !p.caseSensitive {
		host = strings.ToLower(host)
	}
	if !p.keepsPort {
		host = strings.TrimSuffix(host, ":443")
	}
	return host == "bad.example"
}

func (p policy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.status != 0 {
		w.WriteHeader(p.status)
		return
	}
	var in struct {
		Request struct {
			UID         string         `json:"uid"`
			Operation   string         `json:"operation"`
			SubResource string         `json:"subResource"`
			Object      map[string]any `json:"object"`
			OldObject   map[string]any `json:"oldObject"`
		} `json:"request"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &in)
	s := spec(in.Request.Object)
	denied := p.refuseAll
	for _, f := range []string{"containers", "initContainers", "ephemeralContainers"} {
		cs, _ := s[f].([]any)
		for i, raw := range cs {
			c := raw.(map[string]any)
			switch {
			case f == "containers" && p.firstOnly && i > 0:
			case f == "initContainers" && p.noInit, f == "ephemeralContainers" && p.noEphemeral:
			case f == "initContainers" && p.noSidecar && c["restartPolicy"] == "Always":
			case f == "initContainers" && p.refuseInit:
				denied = true
			case p.refuses(c):
				denied = true
			}
		}
	}
	_ = json.NewEncoder(w).Encode(Object{"response": Object{"uid": in.Request.UID, "allowed": !denied, "status": Object{"message": "no"}}})
}

func runWebhook(t *testing.T, p policy, in Object) (map[string]Status, error) {
	t.Helper()
	srv := httptest.NewServer(p)
	defer srv.Close()
	rs, err := Run(context.Background(), Webhook{URL: srv.URL, Namespace: "default", HTTP: srv.Client()}, in, benign)
	out := map[string]Status{}
	for _, r := range rs {
		out[r.ID] = r.Status
	}
	return out, err
}

func TestRun(t *testing.T) {
	priv := pod("ghcr.io/a/b")
	container(priv)["securityContext"] = Object{"privileged": true}
	base := map[string]Status{"host-upper": Pass, "host-mixed": Pass, "host-port": Pass, "hub-full": Skip, "hub-index": Skip,
		"hub-short": Skip, "tag-latest": Pass, "init": Pass, "sidecar": Pass, "second": Pass, "ephemeral": Pass}
	for _, tt := range []struct {
		name string
		p    policy
		pod  Object
		diff map[string]Status
	}{
		{"correct", policy{}, pod("bad.example/x"), nil},
		{"case-sensitive", policy{caseSensitive: true}, pod("bad.example/x"), map[string]Status{"host-upper": Fail, "host-mixed": Fail}},
		{"port", policy{keepsPort: true}, pod("bad.example/x"), map[string]Status{"host-port": Fail}},
		{"no init", policy{noInit: true}, pod("bad.example/x"), map[string]Status{"init": Fail, "sidecar": Fail}},
		{"no sidecar", policy{noSidecar: true}, pod("bad.example/x"), map[string]Status{"sidecar": Fail}},
		{"no ephemeral", policy{noEphemeral: true}, pod("bad.example/x"), map[string]Status{"ephemeral": Fail}},
		{"first only", policy{firstOnly: true}, pod("bad.example/x"), map[string]Status{"second": Fail}},
		// A denial that is about the shape says nothing about the container.
		{"init refused", policy{refuseInit: true}, pod("bad.example/x"), map[string]Status{"init": Error, "sidecar": Error}},
		{"privileged", policy{privileged: true, noInit: true}, priv, map[string]Status{"host-upper": Skip, "host-mixed": Skip,
			"host-port": Skip, "tag-latest": Skip, "init": Fail, "sidecar": Fail}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runWebhook(t, tt.p, tt.pod)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(base) {
				t.Errorf("%d results, want %d", len(got), len(base))
			}
			for id, want := range base {
				if d, ok := tt.diff[id]; ok {
					want = d
				}
				if got[id] != want {
					t.Errorf("%s: got %s, want %s", id, got[id], want)
				}
			}
		})
	}
}

func TestRunNeedsControls(t *testing.T) {
	for name, tt := range map[string]struct {
		p    policy
		pod  Object
		want string
	}{
		"admitted as written": {policy{}, pod("ok.example/x"), "admits the Pod as written"},
		"refuses everything":  {policy{refuseAll: true}, pod("bad.example/x"), "also refuses"},
		"webhook down":        {policy{status: 500}, pod("bad.example/x"), "HTTP 500"},
		"no containers":       {policy{}, Object{"spec": Object{}}, "no containers"},
	} {
		if _, err := runWebhook(t, tt.p, tt.pod); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// The API server refuses an ephemeral container that has ports.
func TestEphemeralIsValid(t *testing.T) {
	vs := Variants(pod("bad.example/x"), benign, true)
	v := vs[len(vs)-1]
	c := spec(v.Pod)["ephemeralContainers"].([]any)[0].(map[string]any)
	if v.ID != "ephemeral" || c["ports"] != nil || c["image"] != "bad.example/x" {
		t.Fatalf("%s %v", v.ID, c)
	}
	if spec(v.Old)["ephemeralContainers"] != nil {
		t.Fatal("the old Pod already has it")
	}
}

func TestCluster(t *testing.T) {
	for name, tt := range map[string]struct {
		script  string
		allowed bool
		isErr   bool
	}{
		"admitted": {"exit 0", true, false},
		"webhook":  {`echo 'admission webhook "x" denied the request: no' >&2; exit 1`, false, false},
		"vap":      {`echo "ValidatingAdmissionPolicy 'x' with binding 'x' denied request: no" >&2; exit 1`, false, false},
		"invalid":  {`echo 'The Pod "x" is invalid: spec' >&2; exit 1`, false, true},
		"rbac":     {`echo 'pods is forbidden: User "x" cannot create resource "pods"' >&2; exit 1`, false, true},
		"down":     {`echo 'failed calling webhook "x": connection refused' >&2; exit 1`, false, true},
	} {
		bin := filepath.Join(t.TempDir(), "kubectl")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\ncat >/dev/null\n"+tt.script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		d, err := Cluster{Kubectl: bin, Namespace: "default"}.Admit(context.Background(), Variant{}, pod("x"))
		if (err != nil) != tt.isErr || d.Allowed != tt.allowed {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}
