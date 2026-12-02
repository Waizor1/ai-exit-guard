//go:build !windows && !darwin

package main

import "context"

func collectPlatformDiagnostics(_ context.Context) diagPlatformInfo {
	return diagPlatformInfo{
		EnvProxy: diagProxyEnv{Process: collectEnvProxy()},
	}
}
