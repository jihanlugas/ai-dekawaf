package helper

import (
	"reflect"
	"testing"
)

func TestF5LogProfileList(t *testing.T) {
	current := []string{`"/Common/Log all requests"`, "/Common/local-bot-defense"}

	got := WithF5LogProfile(current, "/Common/Log all requests")
	want := []string{"/Common/local-bot-defense", "/Common/Log all requests"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("with = %q, want %q", got, want)
	}
	got = WithoutF5LogProfile(current, "/Common/Log all requests")
	if !reflect.DeepEqual(got, []string{"/Common/local-bot-defense"}) {
		t.Fatalf("without = %q", got)
	}
	got = WithoutF5LogProfile(nil, "/Common/x")
	if got == nil || len(got) != 0 {
		t.Fatalf("without on nil = %#v, want empty list", got)
	}
	got = WithF5LogProfile(nil, "/Common/x")
	if !reflect.DeepEqual(got, []string{"/Common/x"}) {
		t.Fatalf("with on nil = %q", got)
	}
}
