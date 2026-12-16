//go:build !linux

package ncmesh

func publishUnnamed(string, []byte) (bool, error) { return false, nil }
