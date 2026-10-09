package sentinel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
)

const (
	enforcementPrefix  = "gAAAAAB"
	requirementsPrefix = "gAAAAAC"
	failurePrefix      = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D"
	defaultMaxAttempts = 500_000
)

type ProofChallenge struct {
	Seed       string
	Difficulty string
}

type proofSolve struct {
	Token    string
	Attempts int
	Solved   bool
}

func (e Environment) SolveProofOfWork(c ProofChallenge) string {
	return e.solveProofOfWork(c).Token
}

func (e Environment) RequirementsToken() string {
	return e.solveRequirementsToken().Token
}

func (e Environment) solveProofOfWork(c ProofChallenge) proofSolve {
	result := e.proofAnswer(c.Seed, c.Difficulty)
	result.Token = enforcementPrefix + result.Token
	return result
}

func (e Environment) solveRequirementsToken() proofSolve {
	seed := strconv.FormatFloat(e.Rand(), 'g', -1, 64)
	result := e.proofAnswer(seed, "0")
	result.Token = requirementsPrefix + result.Token
	return result
}

func (e Environment) proofAnswer(seed, difficulty string) proofSolve {
	maxAttempts := e.maxAttempts()
	start := e.Now()
	payload := e.buildConfig()
	for attempt := 0; attempt < maxAttempts; attempt++ {
		payload[3] = attempt
		payload[9] = int(math.Round(e.Now() - start))
		answer, err := encodeValue(payload)
		if err != nil {
			return proofSolve{Token: failureAnswer(err), Attempts: attempt + 1}
		}
		if meetsDifficulty(proofHash(seed+answer), difficulty) {
			return proofSolve{Token: answer + "~S", Attempts: attempt + 1, Solved: true}
		}
	}
	return proofSolve{Token: failureAnswer(nil), Attempts: maxAttempts}
}

func (e Environment) maxAttempts() int {
	if e.MaxAttempts <= 0 {
		return defaultMaxAttempts
	}
	return e.MaxAttempts
}

func proofHash(value string) string {
	var result uint32 = 2166136261
	for i := 0; i < len(value); i++ {
		result ^= uint32(value[i])
		result *= 16777619
	}
	result ^= result >> 16
	result *= 2246822507
	result ^= result >> 13
	result *= 3266489909
	result ^= result >> 16
	return fmt.Sprintf("%08x", result)
}

func meetsDifficulty(digest, difficulty string) bool {
	if len(difficulty) < len(digest) {
		return digest[:len(difficulty)] <= difficulty
	}
	return digest <= difficulty
}

func encodeValue(value any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return "", fmt.Errorf("encode proof payload: %w", err)
	}
	return base64.StdEncoding.EncodeToString(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

func failureAnswer(cause error) string {
	reason := "e"
	if cause != nil {
		reason = cause.Error()
	}
	encoded, _ := encodeValue(reason)
	return failurePrefix + encoded
}
