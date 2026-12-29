package respell

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
)

func random() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func meta(p Object) Object {
	m, _ := p["metadata"].(map[string]any)
	if m == nil {
		m = Object{}
		p["metadata"] = m
	}
	return m
}

// Webhook asks one validating webhook directly, with an AdmissionReview.
type Webhook struct {
	URL       string
	Namespace string
	HTTP      *http.Client
}

func (w Webhook) Admit(ctx context.Context, v Variant, pod Object) (Decision, error) {
	pod = clone(pod)
	meta(pod)["namespace"] = w.Namespace
	gvk := Object{"group": "", "version": "v1", "kind": "Pod"}
	gvr := Object{"group": "", "version": "v1", "resource": "pods"}
	uid := random()
	req := Object{
		"uid": uid, "kind": gvk, "resource": gvr, "requestKind": gvk, "requestResource": gvr,
		"name": meta(pod)["name"], "namespace": w.Namespace, "operation": "CREATE", "dryRun": true,
		"userInfo": Object{"username": "respell", "groups": []any{"system:authenticated"}},
		"object":   pod, "oldObject": nil,
	}
	if v.Subresource != "" {
		old := clone(v.Old)
		meta(old)["namespace"] = w.Namespace
		req["operation"], req["oldObject"] = "UPDATE", old
		req["subResource"], req["requestSubResource"] = v.Subresource, v.Subresource
	}
	body, err := json.Marshal(Object{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": req})
	if err != nil {
		return Decision{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return Decision{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := w.HTTP.Do(hr)
	if err != nil {
		return Decision{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Decision{}, fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
	}
	var out struct {
		Response *struct {
			UID     string `json:"uid"`
			Allowed bool   `json:"allowed"`
			Status  struct {
				Message string `json:"message"`
			} `json:"status"`
		} `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return Decision{}, fmt.Errorf("webhook answer: %w", err)
	}
	if out.Response == nil || out.Response.UID != uid {
		return Decision{}, errors.New("webhook answer has no response for this request")
	}
	return Decision{Allowed: out.Response.Allowed, Message: out.Response.Status.Message}, nil
}

// Cluster asks an API server with a server-side dry run, so every admission
// plugin, webhook and ValidatingAdmissionPolicy has its say. Nothing is stored.
type Cluster struct {
	Kubectl   string
	Context   string
	Namespace string
}

func (c Cluster) Admit(ctx context.Context, v Variant, pod Object) (Decision, error) {
	if v.Subresource != "" {
		return Decision{}, fmt.Errorf("%w: an ephemeral container needs a running Pod; use --webhook", ErrUnsupported)
	}
	pod = clone(pod)
	m := meta(pod)
	m["namespace"] = c.Namespace
	m["name"] = "respell-" + random() // never an existing Pod
	delete(m, "generateName")
	body, err := json.Marshal(pod)
	if err != nil {
		return Decision{}, err
	}
	args := []string{"create", "--dry-run=server", "-o", "name", "-f", "-"}
	if c.Context != "" {
		args = append(args, "--context", c.Context)
	}
	cmd := exec.CommandContext(ctx, c.Kubectl, args...)
	cmd.Stdin = bytes.NewReader(body)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		return Decision{Allowed: true}, nil
	}
	msg := strings.Join(strings.Fields(stderr.String()), " ")
	if deniedByPolicy(msg) {
		return Decision{Message: msg}, nil
	}
	return Decision{}, fmt.Errorf("no policy decision: %s (%w)", msg, err)
}

// deniedByPolicy tells a policy's refusal from an invalid object, missing RBAC
// or an unreachable webhook, which all fail the same way in kubectl.
func deniedByPolicy(msg string) bool {
	for _, s := range []string{"denied the request", "denied request:", "violates PodSecurity"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
