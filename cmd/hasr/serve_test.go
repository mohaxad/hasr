package main

import "testing"

func TestScanRequestValidate(t *testing.T) {
	ok := func(seed string) scanRequest {
		return scanRequest{JobID: "abcdefgh12", Token: "t", Callback: "http://hasr.internal/cb/abcdefgh12", Seeds: []string{seed}}
	}
	good := ok(" Alshehri.DEV. ")
	if err := good.validate(); err != nil || good.Seeds[0] != "alshehri.dev" {
		t.Fatalf("valid request rejected: %v %q", err, good.Seeds[0])
	}
	idn := ok("example.xn--mgberp4a5d4ar") // .السعودية
	if err := idn.validate(); err != nil {
		t.Errorf("IDN TLD rejected: %v", err)
	}
	bad := []scanRequest{
		ok("com.sa"), ok("gov.sa"), ok("github.io"), ok("xn--mgberp4a5d4ar"), ok("10.0.0.1"), ok("localhost"), ok("example.com:8443"), ok("a b.com"), ok(""), ok("http://x.com"),
		{JobID: "abcdefgh12", Token: "t", Callback: "http://x/cb", Seeds: []string{"a.com", "b.com"}},
		{JobID: "abcdefgh12", Token: "", Callback: "http://x/cb", Seeds: []string{"a.com"}},
		{JobID: "../etc", Token: "t", Callback: "http://x/cb", Seeds: []string{"a.com"}},
		{JobID: "abcdefgh12", Token: "t", Callback: "file:///x", Seeds: []string{"a.com"}},
	}
	for i, r := range bad {
		if err := r.validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, r)
		}
	}
}
