package pathfind

import "testing"

func TestParseEndpoint(t *testing.T) {
	tests := []struct {
		in      string
		host    string
		port    int
		pinned  bool
		wantErr bool
	}{
		{"collect.example.com", "collect.example.com", 0, false, false},
		{"10.0.0.5", "10.0.0.5", 0, false, false},
		{"2001:db8::1", "2001:db8::1", 0, false, false},
		{"[2001:db8::1]:9443", "2001:db8::1", 9443, true, false},
		{"collect.example.com:9443", "collect.example.com", 9443, true, false},
		{"10.0.0.5:443", "10.0.0.5", 443, true, false},
		{"", "", 0, false, true},
		{":443", "", 0, false, true},
		{"host:99999", "", 0, false, true},
		{"host:-1", "", 0, false, true},
	}
	for _, tt := range tests {
		got, err := ParseEndpoint(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("%q: want error", tt.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tt.in, err)
			continue
		}
		if got.Host != tt.host || got.Port != tt.port || got.Pinned != tt.pinned {
			t.Errorf("%q: got %+v", tt.in, got)
		}
	}
}
