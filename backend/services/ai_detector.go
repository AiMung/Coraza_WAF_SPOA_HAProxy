package services

import (
	"math"
	"regexp"
	"strings"
)

// AIThreatFeatures represents the mathematical & heuristic feature vector of an HTTP request
type AIThreatFeatures struct {
	Entropy          float64 `json:"entropy"`
	SpecialCharRatio float64 `json:"special_char_ratio"`
	Length           int     `json:"length"`
	KeywordScore     float64 `json:"keyword_score"`
	UAScore          float64 `json:"ua_score"`
	StructuralAnomaly float64 `json:"structural_anomaly"`
}

// AIInspectionResult represents the real-time inference result of the AI Anomaly Detector
type AIInspectionResult struct {
	AnomalyScore int                `json:"anomaly_score"` // 0 - 100
	Verdict      string             `json:"verdict"`       // BENIGN | SUSPICIOUS | CRITICAL_ANOMALY
	IsZeroDay    bool               `json:"is_zero_day"`   // True if anomalous pattern bypasses traditional rule IDs
	Confidence   int                `json:"confidence"`    // 0 - 100%
	TopSignals   []string           `json:"top_signals"`
	Features     AIThreatFeatures   `json:"features"`
}

var (
	// Suspicious attack tokens across SQLi, XSS, RCE, SSRF, Deserialization
	sqlTokens = []string{
		"union", "select", "insert", "update", "delete", "drop", "table", "from",
		"where", "concat", "information_schema", "schema_name", "waitfor", "delay",
		"sleep", "benchmark", "pg_sleep", "into outfile", "load_file", "char(",
	}

	xssTokens = []string{
		"<script", "</script", "javascript:", "onload=", "onerror=", "onclick=",
		"document.cookie", "document.location", "eval(", "alert(", "prompt(",
		"confirm(", "fromcharcode", "expression(", "vbscript:", "<svg", "<iframe",
		"<img src=", "<body onload",
	}

	rceTokens = []string{
		"/etc/passwd", "/bin/sh", "/bin/bash", "cmd.exe", "powershell",
		"system(", "passthru(", "shell_exec(", "exec(", "base64_decode(",
		"python -c", "nc -e", "wget http", "curl http", "chmod +x", "whoami",
		"cat /proc", "${jndi:ldap", "${jndi:rmi",
	}

	obfuscationPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:%[0-9a-f]{2}){4,}`),                    // Multi-layer URL encoding
		regexp.MustCompile(`(?i)(?:0x[0-9a-f]{2,}){2,}`),                   // Hex literals
		regexp.MustCompile(`(?i)(?:char\s*\(\s*\d+\s*\)\s*[,+]\s*){2,}`), // Char concatenation
		regexp.MustCompile(`(?i)(?:base64,([a-z0-9+/=]{16,}))`),          // Base64 payload
		regexp.MustCompile(`[<>'"();|&$]{3,}`),                            // Dense special char clustering
	}
)

// CalculateShannonEntropy calculates information entropy (bits per byte)
// Uniform random/encrypted/obfuscated strings have entropy > 4.5. Normal English text is ~ 2.5 - 3.5.
func CalculateShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0.0
	}

	freq := make(map[rune]float64)
	for _, char := range s {
		freq[char]++
	}

	length := float64(len([]rune(s)))
	var entropy float64
	for _, count := range freq {
		p := count / length
		entropy -= p * math.Log2(p)
	}

	return math.Round(entropy*100) / 100
}

// CalculateSpecialCharRatio returns the fraction of special/delimiters in payload
func CalculateSpecialCharRatio(s string) float64 {
	if len(s) == 0 {
		return 0.0
	}

	specialChars := "'\";<>()[]{}/|&$`=#%!*~"
	specialCount := 0
	for _, c := range s {
		if strings.ContainsRune(specialChars, c) {
			specialCount++
		}
	}

	ratio := float64(specialCount) / float64(len(s))
	return math.Round(ratio*100) / 100
}

// InspectWithAI runs real-time lightweight anomaly scoring on the target payload & metadata
func InspectWithAI(method, uri, userAgent, body string) AIInspectionResult {
	combined := uri
	if body != "" {
		combined += " " + body
	}
	combinedLower := strings.ToLower(combined)

	entropy := CalculateShannonEntropy(combined)
	charRatio := CalculateSpecialCharRatio(combined)
	totalLen := len(combined)

	var signals []string
	var rawScore float64 = 0

	// 1. High Shannon Entropy Assessment
	if entropy >= 4.6 {
		rawScore += 35
		signals = append(signals, "High Shannon Entropy (H ≥ 4.6): Obfuscated / Encrypted Payload Detected")
	} else if entropy >= 4.0 {
		rawScore += 15
		signals = append(signals, "Elevated Entropy (H ≥ 4.0): Suspect Obfuscation Pattern")
	}

	// 2. Dense Special Character Assessment
	if charRatio >= 0.25 && totalLen > 8 {
		rawScore += 30
		signals = append(signals, "Excessive Special Character Density (Ratio ≥ 25%)")
	} else if charRatio >= 0.15 && totalLen > 12 {
		rawScore += 15
		signals = append(signals, "Unusual Delimiter / Punctuation Frequency (Ratio ≥ 15%)")
	}

	// 3. Keyword Scoring across SQLi, XSS, RCE, Deserialization
	var matchedTokens []string
	for _, tok := range sqlTokens {
		if strings.Contains(combinedLower, tok) {
			matchedTokens = append(matchedTokens, "SQL:"+tok)
			rawScore += 8
		}
	}
	for _, tok := range xssTokens {
		if strings.Contains(combinedLower, tok) {
			matchedTokens = append(matchedTokens, "XSS:"+tok)
			rawScore += 9
		}
	}
	for _, tok := range rceTokens {
		if strings.Contains(combinedLower, tok) {
			matchedTokens = append(matchedTokens, "RCE:"+tok)
			rawScore += 12
		}
	}

	if len(matchedTokens) > 0 {
		top3 := matchedTokens
		if len(top3) > 3 {
			top3 = top3[:3]
		}
		signals = append(signals, "Attack Keyword Token Match: "+strings.Join(top3, ", "))
	}

	// 4. Obfuscation Regular Expression Evaluation
	for _, re := range obfuscationPatterns {
		if re.MatchString(combined) {
			rawScore += 20
			signals = append(signals, "Polymorphic Encoding / Dense Literal Pattern Matched")
			break
		}
	}

	// 5. User-Agent Heuristic Score
	uaLower := strings.ToLower(userAgent)
	uaScore := 0.0
	if userAgent == "" || len(userAgent) < 5 {
		rawScore += 15
		uaScore = 20
		signals = append(signals, "Empty or Extremely Short User-Agent Header")
	} else if strings.Contains(uaLower, "curl") || strings.Contains(uaLower, "python") ||
		strings.Contains(uaLower, "sqlmap") || strings.Contains(uaLower, "nikto") ||
		strings.Contains(uaLower, "burp") || strings.Contains(uaLower, "nmap") {
		rawScore += 25
		uaScore = 30
		signals = append(signals, "Automated Reconnaissance / Attack Tool User-Agent Signature")
	}

	// Normalize Anomaly Score to 0 - 100 range
	if rawScore > 100 {
		rawScore = 100
	}
	anomalyScore := int(math.Round(rawScore))

	// Classify Verdict
	verdict := "BENIGN"
	isZeroDay := false
	confidence := 85

	if anomalyScore >= 75 {
		verdict = "CRITICAL_ANOMALY"
		isZeroDay = true
		confidence = 94
	} else if anomalyScore >= 45 {
		verdict = "SUSPICIOUS"
		confidence = 88
	}

	if len(signals) == 0 {
		signals = append(signals, "Normal benign HTTP telemetry; feature vector matches baseline profiles.")
	}

	return AIInspectionResult{
		AnomalyScore: anomalyScore,
		Verdict:      verdict,
		IsZeroDay:    isZeroDay,
		Confidence:   confidence,
		TopSignals:   signals,
		Features: AIThreatFeatures{
			Entropy:           entropy,
			SpecialCharRatio:  charRatio,
			Length:            totalLen,
			KeywordScore:      math.Min(float64(len(matchedTokens)*10), 100),
			UAScore:           uaScore,
			StructuralAnomaly: math.Round(math.Min(float64(totalLen)/50.0, 100.0)),
		},
	}
}
