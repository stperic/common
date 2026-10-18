package mcp

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSchemaObjectsPreservesBooleanValues(t *testing.T) {
	input := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{"patch": true, "enabled": map[string]any{"type": "boolean", "default": false, "readOnly": true, "enum": []any{false, true}}},
	}
	raw, err := json.Marshal(objectSchemas(input))
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"object","additionalProperties":{"not":{}},"properties":{"patch":{},"enabled":{"type":"boolean","default":false,"readOnly":true,"enum":[false,true]}}}`, string(raw))
}
