// Package output writes the inventory files. For now only JSON:
// inventory.json (the whole model.Inventory) and graph.json (its Graph).
// The CBOM, workbook and HTML writers belong here too and read the same
// model.Inventory.
package output

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/mohaxad/hasr/internal/model"
)

// WriteJSON writes inventory.json and graph.json into dir.
func WriteJSON(dir string, inv *model.Inventory) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "inventory.json"), inv); err != nil {
		return err
	}
	return writeFile(filepath.Join(dir, "graph.json"), inv.Graph)
}

func writeFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
