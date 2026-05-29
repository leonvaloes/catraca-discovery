package report

import (
	"encoding/json"
	"os"

	"catraca-discovery/internal/model"
)

func WriteJSON(path string, result model.ScanResult) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
