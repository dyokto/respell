package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dyokto/respell/internal/respell"
)

func TestReportExitStatus(t *testing.T) {
	for want, statuses := range map[int][]respell.Status{
		0: {respell.Pass, respell.Skip},
		1: {respell.Pass, respell.Error},
		2: {respell.Pass, respell.Error, respell.Fail},
	} {
		var rs []respell.Result
		for _, s := range statuses {
			rs = append(rs, respell.Result{Status: s})
		}
		if got := report(&bytes.Buffer{}, rs, false); got != want {
			t.Errorf("%v: exit %d, want %d", statuses, got, want)
		}
	}
	// Nothing was decided.
	if got := report(&bytes.Buffer{}, []respell.Result{{Status: respell.Skip}}, true); got != 1 {
		t.Errorf("only skips: exit %d, want 1", got)
	}
}

func TestRunArguments(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	const pod = "apiVersion: v1\nkind: Pod\nspec: {containers: [{name: a, image: x}]}\n"
	for _, tt := range []struct {
		args       []string
		stdin      string
		code       int
		out, errIs string
	}{
		{[]string{"--version"}, "", 0, "respell ", ""},
		{nil, "", 1, "", "Exit status"},
		{[]string{"-f", "-"}, "apiVersion: apps/v1\nkind: Deployment\n", 1, "", "want a v1 Pod"},
		{[]string{"-f", "-", "--webhook", srv.URL}, pod, 1, "", "HTTP 404"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), tt.args, strings.NewReader(tt.stdin), &stdout, &stderr)
		if code != tt.code || !strings.Contains(stdout.String(), tt.out) || !strings.Contains(stderr.String(), tt.errIs) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tt.args, code, stdout.String(), stderr.String())
		}
	}
}
