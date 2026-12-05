package main

import "testing"

func TestParseWorkerArgs(t *testing.T) {
	tests := []struct {
		name               string
		args               []string
		wantWorker         bool
		wantCtrlAddr       string
		wantToken          string
		wantTakeover       bool
		wantServiceManaged bool
	}{
		{
			name: "supervisor default",
			args: nil,
		},
		{
			name:         "worker console mode",
			args:         []string{"--worker", "--ctrl-addr=127.0.0.1:29999", "--token=abc"},
			wantWorker:   true,
			wantCtrlAddr: "127.0.0.1:29999",
			wantToken:    "abc",
		},
		{
			name:               "worker service managed mode",
			args:               []string{"--worker", "--ctrl-addr=127.0.0.1:29999", "--token=abc", "--service-managed"},
			wantWorker:         true,
			wantCtrlAddr:       "127.0.0.1:29999",
			wantToken:          "abc",
			wantServiceManaged: true,
		},
		{
			name:               "worker takeover and service managed",
			args:               []string{"--worker", "--ctrl-addr=127.0.0.1:29999", "--token=abc", "--takeover", "--service-managed"},
			wantWorker:         true,
			wantCtrlAddr:       "127.0.0.1:29999",
			wantToken:          "abc",
			wantTakeover:       true,
			wantServiceManaged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w, addr, tok, takeover, svc := parseWorkerArgs(tc.args)
			if w != tc.wantWorker || addr != tc.wantCtrlAddr || tok != tc.wantToken ||
				takeover != tc.wantTakeover || svc != tc.wantServiceManaged {
				t.Fatalf("parseWorkerArgs(%v) = (%v, %q, %q, %v, %v), want (%v, %q, %q, %v, %v)",
					tc.args, w, addr, tok, takeover, svc,
					tc.wantWorker, tc.wantCtrlAddr, tc.wantToken, tc.wantTakeover, tc.wantServiceManaged)
			}
		})
	}
}
