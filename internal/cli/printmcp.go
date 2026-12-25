package cli

import (
	"encoding/json"
	"fmt"

	"riglink/internal/paths"
)

func runPrintMCP() error {
	exePath, err := paths.ExePath()
	if err != nil {
		return err
	}
	snippet := map[string]any{
		"mcpServers": map[string]any{
			"riglink": map[string]any{
				"command": exePath,
				"args":    []string{"mcp"},
			},
		},
	}
	b, err := json.MarshalIndent(snippet, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
