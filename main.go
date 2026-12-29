// Command respell checks that an admission policy gives the same answer to the
// same Pod, however it is spelled.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/dyokto/respell/internal/respell"
)

// version is set by the release build with -X. go install leaves it empty, and
// the module version is used.
var version string

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

const usage = `respell sends a Pod your admission policy refuses again in other spellings
that mean the same thing, and fails if the policy admits one.

  respell -f denied-pod.yaml                        # current kubectl context, server-side dry run
  respell -f denied-pod.yaml --webhook https://...  # one validating webhook, directly

Exit status: 0 no spelling got through, 2 at least one did, 1 no result.

Flags:
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("respell", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	file := fs.String("f", "", "the Pod the policy refuses, YAML or JSON (- for stdin)")
	webhook := fs.String("webhook", "", "URL of a validating webhook to ask instead of a cluster")
	cacert := fs.String("cacert", "", "CA certificate for --webhook, instead of the system roots")
	serverName := fs.String("server-name", "", "name in the certificate of --webhook, when the URL has another (a port-forward)")
	kubectl := fs.String("kubectl", "kubectl", "kubectl binary")
	kctx := fs.String("context", "", "kubectl context (default: the current one)")
	ns := fs.String("n", "default", "namespace")
	benign := fs.String("benign-image", "registry.k8s.io/pause:3.10", "an image the policy admits")
	asJSON := fs.Bool("json", false, "print results as JSON")
	timeout := fs.Duration("timeout", time.Minute, "time limit for the whole run")
	showVersion := fs.Bool("version", false, "print the version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if *showVersion {
		fmt.Fprintln(stdout, "respell", versionString())
		return 0
	}
	fatal := func(err error) int { fmt.Fprintln(stderr, "respell:", err); return 1 }
	if *file == "" || fs.NArg() > 0 {
		fs.Usage()
		return 1
	}
	pod, err := load(*file, stdin)
	if err != nil {
		return fatal(err)
	}
	var target respell.Target = respell.Cluster{Kubectl: *kubectl, Context: *kctx, Namespace: *ns}
	if *webhook != "" {
		hc, err := client(*cacert, *serverName)
		if err != nil {
			return fatal(err)
		}
		target = respell.Webhook{URL: *webhook, Namespace: *ns, HTTP: hc}
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	results, err := respell.Run(ctx, target, pod, *benign)
	if err != nil {
		return fatal(err)
	}
	return report(stdout, results, *asJSON)
}

func load(path string, stdin io.Reader) (respell.Object, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	var pod respell.Object
	if err := yaml.Unmarshal(b, &pod); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if pod["kind"] != "Pod" || pod["apiVersion"] != "v1" {
		return nil, fmt.Errorf("%s: want a v1 Pod, got %v %v", path, pod["apiVersion"], pod["kind"])
	}
	return pod, nil
}

func client(cacert, serverName string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	if cacert != "" {
		pem, err := os.ReadFile(cacert)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificate", cacert)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr}, nil
}

// report prints the results. An error exits 1 unless something got through: a
// run that could not decide is not a clean one.
func report(w io.Writer, results []respell.Result, asJSON bool) int {
	n := map[respell.Status]int{}
	for _, r := range results {
		n[r.Status]++
	}
	if asJSON {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		_ = e.Encode(map[string]any{"schema": "respell.results/v1", "results": results})
	} else {
		for _, r := range results {
			fmt.Fprintf(w, "%-5s  %-11s %s\n                   %s\n", r.Status, r.ID, r.Name, r.Detail)
		}
		fmt.Fprintf(w, "\n%d pass, %d fail, %d skip, %d error\n", n[respell.Pass], n[respell.Fail], n[respell.Skip], n[respell.Error])
	}
	switch {
	case n[respell.Fail] > 0:
		return 2
	case n[respell.Error] > 0 || n[respell.Pass] == 0:
		return 1
	}
	return 0
}
