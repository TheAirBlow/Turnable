package config

import "github.com/theairblow/turnable/pkg/flags"

func init() {
	flags.Register(flags.Def{
		Key:         "non_interactive",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "disable interactive prompts (always true and locked in service mode)",
	})
}
