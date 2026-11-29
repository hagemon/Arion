package runtime

import "arion.local/core/application"

// Re-exported custom polishing prompt context and length limits.
const (
	LocalPolishContextTokens        = application.LocalPolishContextTokens
	MaxLocalCustomPolishPromptRunes = application.MaxLocalCustomPolishPromptRunes
	MaxCloudCustomPolishPromptRunes = application.MaxCloudCustomPolishPromptRunes
)
