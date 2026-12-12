// Package init registers every built-in handler and provider.
package init

import (
	"github.com/theairblow/turnable/pkg/cloak"
	"github.com/theairblow/turnable/pkg/common"
	"github.com/theairblow/turnable/pkg/config/providers"
	"github.com/theairblow/turnable/pkg/connection"
	"github.com/theairblow/turnable/pkg/connection/direct"
	"github.com/theairblow/turnable/pkg/connection/relay"
	"github.com/theairblow/turnable/pkg/platform"
	"github.com/theairblow/turnable/pkg/platform/vk"
	"github.com/theairblow/turnable/pkg/platform/vkteams"
)

// init registers every built-in handler and provider
func init() {
	// Config Providers
	common.ProvidersHolder = providers.Providers
	providers.Providers.Register(&providers.RawProvider{})
	providers.Providers.Register(&providers.JSONProvider{})

	// Connection Handlers
	common.ConnectionsHolder = connection.Handlers
	connection.Handlers.Register(&relay.Handler{})
	connection.Handlers.Register(&direct.Handler{})

	// Platform Handlers
	common.PlatformsHolder = platform.Handlers
	platform.Handlers.Register(&vk.Handler{})
	platform.Handlers.Register(&vkteams.Handler{})

	// Cloaks
	common.CloaksHolder = cloak.Handlers
	cloak.Handlers.Register(&cloak.NoneHandler{})
	cloak.Handlers.Register(&cloak.MaskHandler{})
	cloak.Handlers.Register(&cloak.SRTPHandler{})
}
