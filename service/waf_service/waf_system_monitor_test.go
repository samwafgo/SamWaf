package waf_service

import (
	"errors"
	"sync/atomic"
	"testing"
)

func TestLoadStaticCPUInfoCachedOnce(t *testing.T) {
	var calls int32
	svc := &WafSystemMonitorService{
		staticCPUReader: func() (string, int32, error) {
			atomic.AddInt32(&calls, 1)
			return "Apple M6", 12, nil
		},
	}

	svc.loadStaticCPUInfo()
	svc.loadStaticCPUInfo()
	svc.loadStaticCPUInfo()

	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("expected staticCPUReader to be called once, got %d", got)
	}
	if svc.cachedCPUModelName != "Apple M6" {
		t.Fatalf("expected ModelName 'Apple M6', got %q", svc.cachedCPUModelName)
	}
	if svc.cachedCPUCores != 12 {
		t.Fatalf("expected Cores 12, got %d", svc.cachedCPUCores)
	}
	if svc.cachedLogicalCnt <= 0 || svc.cachedPhysicalCnt <= 0 {
		t.Fatalf("expected positive CPU counts, got physical=%d logical=%d", svc.cachedPhysicalCnt, svc.cachedLogicalCnt)
	}
}

func TestLoadStaticCPUInfoFallbackOnError(t *testing.T) {
	svc := &WafSystemMonitorService{
		staticCPUReader: func() (string, int32, error) {
			return "", 0, errors.New("mock static cpu read failed")
		},
	}

	svc.loadStaticCPUInfo()

	if svc.cachedCPUCores <= 0 {
		t.Fatalf("expected fallback positive Cores, got %d", svc.cachedCPUCores)
	}
	if svc.cachedPhysicalCnt <= 0 || svc.cachedLogicalCnt <= 0 {
		t.Fatalf("expected positive fallback counts, got physical=%d logical=%d", svc.cachedPhysicalCnt, svc.cachedLogicalCnt)
	}
}

func TestGetCPUInfoBasic(t *testing.T) {
	svc := &WafSystemMonitorService{}
	info, err := svc.getCPUInfo()
	if err != nil {
		t.Fatalf("getCPUInfo returned unexpected error: %v", err)
	}
	if info.Cores <= 0 || info.LogicalCnt <= 0 || info.PhysicalCnt <= 0 {
		t.Fatalf("expected positive CPU counts, got %+v", info)
	}
}
