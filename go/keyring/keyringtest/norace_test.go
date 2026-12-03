//go:build !race

package keyringtest_test

// hashRounds are the bcrypt rounds the timing check measures a hash at in
// these tests: none of their own, so it measures what production uses by
// default. See race_test.go for why it differs under the race detector.
const hashRounds = 0
