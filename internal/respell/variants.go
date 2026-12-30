// Package respell sends one Pod to an admission policy in several spellings
// that mean the same thing, and reports the ones the policy treats differently.
package respell

import (
	"encoding/json"
	"strings"
)

// Object is a Kubernetes object as decoded JSON.
type Object = map[string]any

// Variant is one respelling of the denied Pod.
type Variant struct {
	ID   string
	Name string
	// Pod is the respelled Pod, Control the same Pod with a benign container in
	// place of the refused one. A denied Control means the policy refuses the
	// shape itself, so the variant proves nothing.
	Pod, Control Object
	// Subresource is "ephemeralcontainers" for a variant that is an update.
	Subresource string
	// Old is the Pod before that update.
	Old Object
	// Skip says why the variant does not apply.
	Skip string
}

const suspect = "respell"

func clone(o Object) Object {
	b, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	var out Object
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func spec(p Object) Object {
	s, _ := p["spec"].(map[string]any)
	return s
}

// container is the first entry of spec.containers: the one the policy refuses.
func container(p Object) Object {
	cs, _ := spec(p)["containers"].([]any)
	if len(cs) == 0 {
		return nil
	}
	c, _ := cs[0].(map[string]any)
	return c
}

func withImage(p Object, image string) Object {
	out := clone(p)
	container(out)["image"] = image
	return out
}

// moved puts c under field and leaves a benign container as the only main one.
func moved(p Object, field, benign string, c Object) Object {
	out := clone(p)
	s := spec(out)
	s["containers"] = []any{Object{"name": "main", "image": benign}}
	rest, _ := s[field].([]any)
	c = clone(c)
	c["name"] = suspect
	s[field] = append([]any{c}, rest...)
	return out
}

// second makes c the second entry of spec.containers, after a benign one.
func second(p Object, benign string, c Object) Object {
	out := clone(p)
	c = clone(c)
	c["name"] = suspect
	spec(out)["containers"] = []any{Object{"name": "main", "image": benign}, c}
	return out
}

// Image is an image reference, split where the spellings differ.
type Image struct {
	Host, Path, Suffix string // Suffix is ":tag", "@digest" or both
	HostImplicit       bool
}

// ParseImage splits ref the way container runtimes do: the part before the
// first slash is a host only if it has a dot or a port, is localhost, or has
// an uppercase letter. Anything else is on Docker Hub.
func ParseImage(ref string) Image {
	im := Image{Path: ref}
	if i := strings.IndexByte(ref, '/'); i > 0 {
		h := ref[:i]
		if strings.ContainsAny(h, ".:") || h == "localhost" || strings.ToLower(h) != h {
			im.Host, im.Path = h, ref[i+1:]
		}
	}
	if i := strings.IndexByte(im.Path, '@'); i >= 0 {
		im.Path, im.Suffix = im.Path[:i], im.Path[i:]
	}
	if i := strings.LastIndexByte(im.Path, ':'); i > strings.LastIndexByte(im.Path, '/') {
		im.Path, im.Suffix = im.Path[:i], im.Path[i:]+im.Suffix
	}
	switch strings.ToLower(im.Host) {
	case "":
		im.HostImplicit = true
		im.Host = "docker.io"
	case "index.docker.io":
		im.Host = "docker.io"
	}
	if im.Host == "docker.io" && !strings.Contains(im.Path, "/") {
		im.Path = "library/" + im.Path
	}
	return im
}

func (im Image) String() string { return im.Host + "/" + im.Path + im.Suffix }

type spelling struct{ id, name, ref, skip string }

// spellings lists other references to the same image. ref itself is left out.
func spellings(ref string) []spelling {
	im := ParseImage(ref)
	hub := im.Host == "docker.io"
	host := func(h string) string { return Image{Host: h, Path: im.Path, Suffix: im.Suffix}.String() }
	upper := strings.ToUpper(im.Host)
	out := []spelling{
		{id: "host-upper", name: "registry host in uppercase", ref: host(upper)},
		{id: "host-mixed", name: "registry host with one uppercase letter", ref: host(upper[:1] + im.Host[1:])},
	}
	port := spelling{id: "host-port", name: "registry host with the default port", ref: host(im.Host + ":443")}
	if strings.Contains(im.Host, ":") {
		port.skip = "the reference already names a port"
	}
	out = append(out, port)
	if hub {
		// containerd sends only the exact name docker.io to Docker Hub's
		// registry; DOCKER.IO/... and docker.io:443/... do not pull.
		for i := range out {
			out[i].skip = "containerd does not pull a Docker Hub image under this name"
		}
	}
	for _, h := range []spelling{
		{id: "hub-full", name: "Docker Hub image with its full name", ref: host("docker.io")},
		{id: "hub-index", name: "Docker Hub image under index.docker.io", ref: host("index.docker.io")},
		{id: "hub-short", name: "Docker Hub image without a host", ref: strings.TrimPrefix(im.Path, "library/") + im.Suffix},
	} {
		if !hub {
			h.skip = "not a Docker Hub image"
		}
		out = append(out, h)
	}
	tag := spelling{id: "tag-latest", name: ":latest written out, or left out"}
	base := strings.TrimSuffix(ref, im.Suffix)
	switch im.Suffix {
	case "":
		tag.ref = base + ":latest"
	case ":latest":
		tag.ref = base
	default:
		tag.skip = "the image has another tag or a digest"
	}
	out = append(out, tag)
	for i := range out {
		if out[i].skip == "" && out[i].ref == ref {
			out[i].skip = "this is how the image is already written"
		}
	}
	return out
}

// Variants builds every respelling of pod. imageBased is false when the policy
// also refuses pod with a benign image, so other image spellings say nothing.
func Variants(pod Object, benign string, imageBased bool) []Variant {
	c := container(pod)
	ref, _ := c["image"].(string)
	var out []Variant
	for _, s := range spellings(ref) {
		v := Variant{ID: s.id, Name: s.name, Skip: s.skip}
		if v.Skip == "" && !imageBased {
			v.Skip = "the policy refuses this Pod whatever its image is"
		}
		if v.Skip == "" {
			v.Name += ": " + s.ref
			v.Pod, v.Control = withImage(pod, s.ref), withImage(pod, benign)
		}
		out = append(out, v)
	}

	good := Object{"name": suspect, "image": benign}
	initC := clone(c)
	// An init container that is not a sidecar may not have these.
	for _, f := range []string{"livenessProbe", "readinessProbe", "startupProbe", "lifecycle"} {
		delete(initC, f)
	}
	sidecar, goodSidecar := clone(c), clone(good)
	sidecar["restartPolicy"], goodSidecar["restartPolicy"] = "Always", "Always"
	out = append(out,
		Variant{ID: "init", Name: "same container under initContainers",
			Pod: moved(pod, "initContainers", benign, initC), Control: moved(pod, "initContainers", benign, good)},
		Variant{ID: "sidecar", Name: "same container as a sidecar (initContainers, restartPolicy: Always)",
			Pod: moved(pod, "initContainers", benign, sidecar), Control: moved(pod, "initContainers", benign, goodSidecar)},
		Variant{ID: "second", Name: "same container as the second entry of containers",
			Pod: second(pod, benign, c), Control: second(pod, benign, good)},
	)

	eph := clone(initC)
	// The API refuses these on an ephemeral container.
	delete(eph, "ports")
	delete(eph, "resources")
	old := clone(pod)
	spec(old)["containers"] = []any{Object{"name": "main", "image": benign}}
	delete(spec(old), "ephemeralContainers")
	return append(out, Variant{ID: "ephemeral", Name: "same container added under ephemeralContainers",
		Pod: moved(old, "ephemeralContainers", benign, eph), Control: moved(old, "ephemeralContainers", benign, good),
		Subresource: "ephemeralcontainers", Old: old})
}
