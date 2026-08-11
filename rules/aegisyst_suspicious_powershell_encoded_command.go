// Package detections is Panther's rule directory.
// This file was generated from a Sigma rule by Aegisyst.
package detections

import (
	"strings"

	"github.com/panther-labs/panther/pkg/rules"
)

// Aegisyst_Suspicious_PowerShell_Encoded_Command — auto-generated Panther detection
// Source: Sigma rule "Suspicious PowerShell Encoded Command"
var Aegisyst_Suspicious_PowerShell_Encoded_CommandMetadata = rules.Metadata{
	ID:          "Aegisyst_Suspicious_PowerShell_Encoded_Command",
	DisplayName: "Suspicious PowerShell Encoded Command",
	Description: "Suspicious PowerShell Encoded Command",
	Severity:    rules.SeverityMEDIUM,
	Reports: map[string][]string{
		"MITRE ATT&CK": {},
	},
	Reference: []string{
		// Add MITRE ATT&CK references here
	},
	Runbook: "Investigate the alerting host and user; validate against approved change tickets.",
	Tags: []string{
		"Aegisyst",
	},
}

// Aegisyst_Suspicious_PowerShell_Encoded_Command returns true when the incoming event matches the detection.
// Generated from Sigma condition: "selection"
func Aegisyst_Suspicious_PowerShell_Encoded_Command(event rules.Event) bool {
	return (event.String("EventID") == "1" && strings.HasSuffix(event.String("ProcessPath"), "\\powershell.exe") && (strings.Contains(event.String("ProcessCommandLine"), "-enc") || strings.Contains(event.String("ProcessCommandLine"), "-EncodedCommand") || strings.Contains(event.String("ProcessCommandLine"), "FromBase64String")))
}

// Tests to be discovered by `go test ./...`.
var Aegisyst_Suspicious_PowerShell_Encoded_CommandTests = []rules.UnitTest{
	{
		Name:           "matches expected activity",
		ExpectedResult: true,
		Log: rules.Log(`{
		  "EventID": "1",
		  "ProcessPath": "\\powershell.exe",
		  "ProcessCommandLine": "-enc"
		}`),
	},
	{
		Name:           "ignores unrelated activity",
		ExpectedResult: false,
		Log: rules.Log(`{"ProcessPath":"/bin/ls","UserName":"nobody"}`),
	},
}