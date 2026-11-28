package prompt

import (
	"strings"
	"testing"

	"arion.local/core/domain"
	"arion.local/desktop/infrastructure/llm/spelling"
)

func TestFormatWithCustomPromptInjection(t *testing.T) {
	l, err := spelling.Load()
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := Selected(l)
	if err != nil {
		t.Fatal(err)
	}

	// Empty custom prompt preserves exact Format output.
	base, err := recipe.Format("今天天气很好。", "chat", domain.PunctuationSmart, domain.RewriteContext{})
	if err != nil {
		t.Fatal(err)
	}
	same, err := recipe.FormatWithCustom("今天天气很好。", "chat", domain.PunctuationSmart, domain.RewriteContext{}, "   ")
	if err != nil {
		t.Fatal(err)
	}
	if base.Messages[0].Content != same.Messages[0].Content {
		t.Fatal("empty custom prompt altered system prompt")
	}

	// Han route injects Chinese custom instructions before # Output.
	hanReq, err := recipe.FormatWithCustom("今天天气很好。", "chat", domain.PunctuationSmart, domain.RewriteContext{}, "使用极简风格")
	if err != nil {
		t.Fatal(err)
	}
	sys := hanReq.Messages[0].Content
	customIdx := strings.Index(sys, "# 用户自定义要求")
	outputIdx := strings.Index(sys, "# Output")
	if customIdx < 0 || !strings.Contains(sys, "使用极简风格") || customIdx > outputIdx {
		t.Fatalf("unexpected Han custom prompt layout: %q", sys)
	}

	// Latin route injects English custom instructions before # Output.
	latReq, err := recipe.FormatWithCustom("Ship the fix today.", "work", domain.PunctuationSmart, domain.RewriteContext{}, "Use bullet points.")
	if err != nil {
		t.Fatal(err)
	}
	latSys := latReq.Messages[0].Content
	if !strings.Contains(latSys, "# Custom Instructions") || !strings.Contains(latSys, "Use bullet points.") {
		t.Fatalf("unexpected Latin custom prompt layout: %q", latSys)
	}
}
