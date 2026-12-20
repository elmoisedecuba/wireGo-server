package wg

import "testing"

func TestIPAllocatorNext(t *testing.T) {
	a, err := NewIPAllocator("10.8.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if a.ServerIP().String() != "10.8.0.1" {
		t.Fatalf("server ip = %s", a.ServerIP())
	}
	ip1, err := a.Next(nil)
	if err != nil {
		t.Fatal(err)
	}
	if ip1 != "10.8.0.2/32" {
		t.Fatalf("ip1=%s", ip1)
	}
	ip2, err := a.Next([]string{"10.8.0.2/32"})
	if err != nil {
		t.Fatal(err)
	}
	if ip2 != "10.8.0.3/32" {
		t.Fatalf("ip2=%s", ip2)
	}
}

func TestValidatePeerAllowedIPs(t *testing.T) {
	a, err := NewIPAllocator("10.8.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ValidatePeerAllowedIPs([]string{"10.8.0.2/32"}); err != nil {
		t.Fatal(err)
	}
	if err := a.ValidatePeerAllowedIPs([]string{"10.8.0.1/32"}); err == nil {
		t.Fatalf("expected server ip to be rejected")
	}
	if err := a.ValidatePeerAllowedIPs([]string{"10.9.0.2/32"}); err == nil {
		t.Fatalf("expected out-of-subnet to be rejected")
	}
}
