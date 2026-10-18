package artifact

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSplitLines(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "unix line endings",
			input:    "line1\nline2\nline3",
			expected: []string{"line1", "line2", "line3"},
		},
		{
			name:     "windows line endings",
			input:    "line1\r\nline2\r\nline3",
			expected: []string{"line1", "line2", "line3"},
		},
		{
			name:     "mixed line endings",
			input:    "line1\nline2\r\nline3",
			expected: []string{"line1", "line2", "line3"},
		},
		{
			name:     "empty lines filtered",
			input:    "line1\n\nline2",
			expected: []string{"line1", "line2"},
		},
		{
			name:     "trailing newline",
			input:    "line1\nline2\n",
			expected: []string{"line1", "line2"},
		},
		{
			name:     "single line",
			input:    "single",
			expected: []string{"single"},
		},
		{
			name:     "empty string",
			input:    "",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitLines(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSplitChecksumLine(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "two spaces",
			input:    "abc123  filename.tar.gz",
			expected: []string{"abc123", "filename.tar.gz"},
		},
		{
			name:     "single space",
			input:    "abc123 filename.tar.gz",
			expected: []string{"abc123", "filename.tar.gz"},
		},
		{
			name:     "tab separator",
			input:    "abc123\tfilename.tar.gz",
			expected: []string{"abc123", "filename.tar.gz"},
		},
		{
			name:     "multiple spaces",
			input:    "abc123     filename.tar.gz",
			expected: []string{"abc123", "filename.tar.gz"},
		},
		{
			name:     "leading space",
			input:    "  abc123  filename.tar.gz",
			expected: []string{"abc123", "filename.tar.gz"},
		},
		{
			name:     "trailing space",
			input:    "abc123  filename.tar.gz  ",
			expected: []string{"abc123", "filename.tar.gz"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := splitChecksumLine(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}
