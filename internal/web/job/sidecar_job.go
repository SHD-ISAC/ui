package job

import (
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service/integration"
)

// SidecarJob periodically reconciles enabled usque and he-ipv6-pool child processes.
type SidecarJob struct {
	runMu         sync.Mutex
	usqueService  integration.UsqueService
	heIpv6Service integration.HeIpv6Service
}

// NewSidecarJob constructs a supervisor reconcile job for panel sidecars.
func NewSidecarJob() *SidecarJob {
	return new(SidecarJob)
}

// Run reconciles usque and he-ipv6-pool sidecar processes with persisted settings.
func (j *SidecarJob) Run() {
	j.runMu.Lock()
	defer j.runMu.Unlock()

	if err := j.usqueService.Reconcile(); err != nil {
		logger.Warning("sidecar job (usque):", err)
	}
	if err := j.heIpv6Service.Reconcile(); err != nil {
		logger.Warning("sidecar job (he-ipv6-pool):", err)
	}
}
