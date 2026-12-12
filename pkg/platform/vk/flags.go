package vk

import "github.com/theairblow/turnable/pkg/flags"

// init registers the VK flags
func init() {
	flags.Register(flags.Def{
		Key:         "vk.managed_mode",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "service mode only: expect accounts to be pushed through the service socket instead of an interactive login",
	})
}
