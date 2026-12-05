//go:build race

package keyringtest_test

// hashRounds are the bcrypt rounds the timing check measures a hash at in
// these tests. The race detector makes bcrypt about four times slower, so a
// hash at the default 12 rounds takes longer than the 500ms Timebox here
// and the check fails on the detector, not the setup. Each round fewer
// halves the work: 8 is a sixteenth, which leaves room for a busy machine
// running every package's tests at once.
const hashRounds = 8
