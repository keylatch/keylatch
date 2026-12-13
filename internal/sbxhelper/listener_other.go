//go:build !linux

package sbxhelper

func osListenerUIDs(string, string) []int { return nil }
