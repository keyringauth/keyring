package faked

import "testing"

type named string

func (named) Decision(string) (bool, bool) { return false, false }
func (named) Record(string, bool)          {}

// latest is the fake that decides for owner now, or nil.
func latest(owner any) Checks {
	mu.Lock()
	defer mu.Unlock()
	if stack := checks[owner]; len(stack) > 0 {
		return stack[len(stack)-1].c
	}

	return nil
}

func instantFor(owner any) bool {
	mu.Lock()
	defer mu.Unlock()

	return instant[owner] > 0
}

func TestInstallsStackWhicheverOrderTheyreUndoneIn(t *testing.T) {
	owner := new(int)
	undoParent := Install(owner, named("parent"))
	undoChild := Install(owner, named("child"))
	undoGrandchild := Install(owner, named("grandchild"))

	undoChild()
	if got := latest(owner); got != named("grandchild") {
		t.Fatalf("with the middle one undone, %v decides", got)
	}
	undoGrandchild()
	if got := latest(owner); got != named("parent") {
		t.Fatalf("with the latest undone, %v decides", got)
	}
	// Undoing twice undoes nothing more.
	undoGrandchild()
	if got := latest(owner); got != named("parent") {
		t.Fatalf("undone twice, %v decides", got)
	}
	undoParent()
	if got := latest(owner); got != nil {
		t.Fatalf("with every one undone, %v decides", got)
	}
}

func TestTheSameFakeInstalledTwiceStaysUntilBothAreUndone(t *testing.T) {
	owner := new(int)
	fake := named("fake")
	undoFirst := Install(owner, fake)
	undoSecond := Install(owner, fake)

	undoSecond()
	if got := latest(owner); got != fake {
		t.Fatalf("with one install left, %v decides", got)
	}
	undoFirst()
	if got := latest(owner); got != nil {
		t.Fatalf("with both undone, %v decides", got)
	}
}

func TestInstantTimeboxesStack(t *testing.T) {
	owner := new(int)
	undoParent := InstallInstantTimebox(owner)
	undoChild := InstallInstantTimebox(owner)

	undoChild()
	undoChild()
	if !instantFor(owner) {
		t.Fatal("the child's undo, twice, undid the parent's")
	}
	undoParent()
	if instantFor(owner) {
		t.Fatal("still instant with every install undone")
	}
}
