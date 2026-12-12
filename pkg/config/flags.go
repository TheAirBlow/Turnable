package config

import "github.com/theairblow/turnable/pkg/flags"

// init registers the config flags
func init() {
	flags.Register(flags.Def{
		Key:         "non_interactive",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "disable interactive prompts, always on in service mode",
	})
}
