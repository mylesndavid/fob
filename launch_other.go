//go:build !darwin || fobtest

package main

func askOnPlugIn(home string) error { return nil }

func stopAskingOnPlugIn(home string) error { return nil }
