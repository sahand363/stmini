package main

import (
	"reflect"
	"testing"
)

func TestSpareCarrierPorts(t *testing.T) {
	tun := []TunnelConfig{{ListenPort: 24111}, {ListenPort: 24112}, {ListenPort: 24113}, {ListenPort: 24114}, {ListenPort: 24115}}
	if got, want := spareCarrierPorts(tun), []int{24116, 24117, 24118, 24119}; !reflect.DeepEqual(got, want) {
		t.Fatalf("slot 1 spares = %v, want %v", got, want)
	}
	tun[0].ListenPort = 24116 // moved once
	if got, want := spareCarrierPorts(tun), []int{24111, 24117, 24118, 24119}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after move = %v, want %v", got, want)
	}
}
