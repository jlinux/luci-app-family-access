package main

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

var fixedTimezone = regexp.MustCompile(`^(?:([A-Za-z]{3,})|<([A-Za-z0-9+-]{3,})>)([+-]?)([0-9]{1,2})(?::([0-9]{2})(?::([0-9]{2}))?)?$`)

func routerLocation(zone, posix string) *time.Location {
	zone = strings.ReplaceAll(strings.TrimSpace(zone), " ", "_")
	posix = strings.TrimSpace(posix)
	if zone != "" && zone != "Local" {
		if location, err := time.LoadLocation(zone); err == nil {
			return location
		}
	}
	if posix == "UTC" || posix == "GMT" {
		return time.UTC
	}
	if parts := fixedTimezone.FindStringSubmatch(posix); parts != nil {
		hours, _ := strconv.Atoi(parts[4])
		minutes, _ := strconv.Atoi(parts[5])
		seconds, _ := strconv.Atoi(parts[6])
		if hours > 24 || minutes > 59 || seconds > 59 || (hours == 24 && minutes+seconds != 0) {
			return nil
		}
		offset := -(hours*3600 + minutes*60 + seconds)
		if parts[3] == "-" {
			offset = -offset
		}
		return time.FixedZone(parts[1]+parts[2], offset)
	}
	return nil
}

func openWrtLocation() (*time.Location, bool) {
	zone, _ := commandOutput("uci", "-q", "get", "system.@system[0].zonename")
	posix, _ := os.ReadFile("/etc/TZ")
	if len(strings.TrimSpace(string(posix))) == 0 {
		posix, _ = commandOutput("uci", "-q", "get", "system.@system[0].timezone")
	}
	if location := routerLocation(string(zone), string(posix)); location != nil {
		return location, true
	}
	if len(strings.TrimSpace(string(zone))) == 0 && len(strings.TrimSpace(string(posix))) == 0 {
		if raw, err := os.ReadFile("/etc/localtime"); err == nil {
			if location, err := time.LoadLocationFromTZData("OpenWrt", raw); err == nil {
				return location, true
			}
		}
	}
	return time.UTC, false
}
