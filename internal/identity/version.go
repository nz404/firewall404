package identity

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var sourceVersion string

// The release build supplies the validated Git tag without its v prefix.
var buildVersion string

func Version() string {
	if buildVersion != "" {
		return buildVersion
	}
	return strings.TrimSpace(sourceVersion)
}
