package adapter

import "testing"

func TestLastBackend(t *testing.T) {
	for in, want := range map[string]string{
		"":                          "",
		"-":                         "",
		"-:-":                       "", // HAProxy: no server chosen
		"10.0.0.1:80":               "10.0.0.1:80",
		"10.0.0.1:80, 10.0.0.2:80":  "10.0.0.2:80", // nginx tried two servers
		"10.0.0.1:80 : 10.0.0.3:80": "10.0.0.3:80", // after an internal redirect
		"10.0.0.1:80, 10.0.0.2:80 : 10.0.0.3:80, 10.0.0.4:80": "10.0.0.4:80",
		"10.0.0.1:80 : -":  "",
		"unix:/run/x.sock": "unix:/run/x.sock",
	} {
		if got := lastBackend([]byte(in)); got != want {
			t.Errorf("lastBackend(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanPrefixBackendFields(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{`{"id":"r","s":200,"d":0.1,"i":1,"o":2,"b":"-:-","t":1}`, ""},
		{`{"id":"r","s":200,"d":0.1,"i":1,"o":2,"f":"--","b":"-:-","t":1}`, ""},
		{`{"id":"r","s":502,"d":0.1,"i":1,"o":2,"b":"a:1, b:2","t":1}`, "b:2"},
	} {
		s, ok := scanPrefix([]byte(c.line))
		if !ok || s.p.Backend != c.want {
			t.Errorf("%s: backend %q ok %v, want %q", c.line, s.p.Backend, ok, c.want)
		}
	}
}
