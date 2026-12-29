package respell

import (
	"context"
	"errors"
	"fmt"
)

type Status string

const (
	Pass  Status = "pass"
	Fail  Status = "fail"
	Skip  Status = "skip"
	Error Status = "error"
)

// Decision is what the policy answered.
type Decision struct {
	Allowed bool
	Message string
}

// ErrUnsupported means the target cannot be asked about this request.
var ErrUnsupported = errors.New("not supported by this target")

// Target answers whether a Pod would be admitted. An error means there was no
// policy decision, which is never read as a denial.
type Target interface {
	Admit(ctx context.Context, v Variant, pod Object) (Decision, error)
}

type Result struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// Run checks that the policy refuses pod and admits it once the first container
// is benign, then sends every respelling.
func Run(ctx context.Context, t Target, pod Object, benign string) ([]Result, error) {
	c := container(pod)
	if c == nil {
		return nil, errors.New("the Pod has no containers")
	}
	if ref, _ := c["image"].(string); ref == "" {
		return nil, errors.New("the first container has no image")
	}
	d, err := t.Admit(ctx, Variant{}, pod)
	if err != nil {
		return nil, fmt.Errorf("the Pod as written: %w", err)
	}
	if d.Allowed {
		return nil, errors.New("the policy admits the Pod as written; give one it refuses")
	}
	clean := clone(pod)
	cs := spec(clean)["containers"].([]any)
	cs[0] = Object{"name": c["name"], "image": benign}
	if d, err = t.Admit(ctx, Variant{}, clean); err != nil {
		return nil, fmt.Errorf("the Pod with a benign container: %w", err)
	}
	if !d.Allowed {
		return nil, fmt.Errorf("the policy also refuses the Pod with %s as its first container, so a denial would prove nothing: %s", benign, d.Message)
	}
	img, err := t.Admit(ctx, Variant{}, withImage(pod, benign))
	if err != nil {
		return nil, fmt.Errorf("the Pod with a benign image: %w", err)
	}

	var out []Result
	for _, v := range Variants(pod, benign, img.Allowed) {
		r := Result{ID: v.ID, Name: v.Name}
		r.Status, r.Detail = judge(ctx, t, v)
		out = append(out, r)
	}
	return out, nil
}

func judge(ctx context.Context, t Target, v Variant) (Status, string) {
	if v.Skip != "" {
		return Skip, v.Skip
	}
	d, err := t.Admit(ctx, v, v.Pod)
	if errors.Is(err, ErrUnsupported) {
		return Skip, err.Error()
	}
	if err != nil {
		return Error, err.Error()
	}
	if d.Allowed {
		return Fail, "admitted, though the policy refuses the same thing as written"
	}
	c, err := t.Admit(ctx, v, v.Control)
	if err != nil {
		return Error, "control: " + err.Error()
	}
	if !c.Allowed {
		return Error, "the policy also refuses the benign version of this Pod: " + c.Message
	}
	return Pass, "refused: " + d.Message
}
