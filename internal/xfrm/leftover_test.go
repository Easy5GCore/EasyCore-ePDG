package xfrm

// EasyCore fix: a leftover policy for the same address is replaced, a policy
// owned by another live CHILD SA is not, and "already gone" errors are
// recognised on removal.

import (
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
)

func fakeNetlink(t *testing.T, add, update func(*netlink.XfrmPolicy) error) {
	t.Helper()
	oa, ou := policyAddFn, policyUpdateFn
	policyAddFn, policyUpdateFn = add, update
	t.Cleanup(func() { policyAddFn, policyUpdateFn = oa, ou })
}

func TestAddOrReplacePolicyReplacesLeftover(t *testing.T) {
	var added, updated int
	fakeNetlink(t,
		func(*netlink.XfrmPolicy) error { added++; return syscall.EEXIST },
		func(*netlink.XfrmPolicy) error { updated++; return nil })
	if err := addOrReplacePolicy(&netlink.XfrmPolicy{}); err != nil {
		t.Fatal(err)
	}
	if added != 1 || updated != 1 {
		t.Fatalf("add=%d update=%d, want 1 and 1", added, updated)
	}
}

func TestAddOrReplacePolicyOtherErrorsPass(t *testing.T) {
	var updated int
	fakeNetlink(t,
		func(*netlink.XfrmPolicy) error { return syscall.EPERM },
		func(*netlink.XfrmPolicy) error { updated++; return nil })
	if err := addOrReplacePolicy(&netlink.XfrmPolicy{}); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("err = %v, want EPERM", err)
	}
	if updated != 0 {
		t.Fatal("non-EEXIST error must not trigger a replace")
	}
}

func TestClaimPoliciesRefusesLiveOwner(t *testing.T) {
	p := ChildSAParams{IfID: 1, RemoteTS: &net.IPNet{IP: net.IPv4(198, 51, 100, 75), Mask: net.CIDRMask(32, 32)}}
	key := policyKey(p)
	t.Cleanup(func() { releasePolicies(key) })
	if err := claimPolicies(key, 0x1111); err != nil {
		t.Fatal(err)
	}
	if err := claimPolicies(key, 0x1111); err != nil {
		t.Fatalf("same owner must be allowed: %v", err)
	}
	if err := claimPolicies(key, 0x2222); !errors.Is(err, ErrPolicyInUse) {
		t.Fatalf("other SA must be refused, got %v", err)
	}
	releasePolicies(key)
	if err := claimPolicies(key, 0x2222); err != nil {
		t.Fatalf("after release the selector is free: %v", err)
	}
}

func TestReleasePoliciesOwnedBy(t *testing.T) {
	_ = claimPolicies("1|a", 7)
	_ = claimPolicies("1|b", 8)
	releasePoliciesOwnedBy(7)
	if err := claimPolicies("1|a", 9); err != nil {
		t.Fatalf("a should be free: %v", err)
	}
	if err := claimPolicies("1|b", 9); !errors.Is(err, ErrPolicyInUse) {
		t.Fatalf("b must still be owned, got %v", err)
	}
	releasePolicies("1|a")
	releasePolicies("1|b")
}

func TestIsNotFound(t *testing.T) {
	for _, e := range []error{syscall.ENOENT, syscall.ESRCH} {
		if !IsNotFound(e) {
			t.Errorf("%v should count as already gone", e)
		}
	}
	if IsNotFound(syscall.EPERM) || IsNotFound(nil) {
		t.Error("EPERM / nil are not 'already gone'")
	}
}
