package vk

import "github.com/theairblow/turnable/pkg/flags"

func init() {
	flags.Register(flags.Def{
		Key:         "vk.manual_captcha",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "skip automatic captcha solving and always ask for a manual solve",
	})
	flags.Register(flags.Def{
		Key:         "vk.manual_managed",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "listen for manual captcha tokens on a random port instead of 1984, for an app managing several instances",
	})
	flags.Register(flags.Def{
		Key:         "vk.proxy",
		Kind:        flags.KindString,
		Default:     "",
		Description: "proxy URL for all VK HTTP traffic; TLS certificate verification is disabled while it is set",
	})
}
