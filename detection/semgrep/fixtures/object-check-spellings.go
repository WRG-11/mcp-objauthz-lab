// Test fixture for rule: mcp-missing-object-authz-check-go
//
// One case for each form the rule names: with and without an error next to the
// record, each way to call the delete, and each call or comparison that counts as
// the check.

package fixtures

func vulnPlain(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	store.DeleteNote(ctx, note.ID)
	return nil
}

func vulnAssigned(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	last = store.DeleteNote(ctx, note.ID)
	return nil
}

func vulnDeclared(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	failed := store.DeleteNote(ctx, note.ID)
	return failed
}

func vulnReturned(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnInIf(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	if failed := store.DeleteNote(ctx, note.ID); failed != nil {
		return failed
	}
	return nil
}

func okGuardPlain(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	requireOrgAccess(session, note)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardInIf(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if denied := requireOrgAccess(session, note); denied != nil {
		return denied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardDeclared(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	denied := requireOrgAccess(session, note)
	audit(denied)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardAssigned(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	last = requireOrgAccess(session, note)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okCompared(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if note.OrgID != session.OrgID {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okComparedReversed(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if session.OrgID != note.OrgID {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okPredicate(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if !canDelete(session, note) {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnPlainErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	store.DeleteNote(ctx, note.ID)
	return nil
}

func vulnAssignedErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	last = store.DeleteNote(ctx, note.ID)
	return nil
}

func vulnDeclaredErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	failed := store.DeleteNote(ctx, note.ID)
	return failed
}

func vulnReturnedErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnInIfErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	// ruleid: mcp-missing-object-authz-check-go
	if failed := store.DeleteNote(ctx, note.ID); failed != nil {
		return failed
	}
	return nil
}

func okGuardPlainErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	requireOrgAccess(session, note)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardInIfErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if denied := requireOrgAccess(session, note); denied != nil {
		return denied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardDeclaredErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	denied := requireOrgAccess(session, note)
	audit(denied)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okGuardAssignedErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	last = requireOrgAccess(session, note)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okComparedErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if note.OrgID != session.OrgID {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okComparedReversedErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if session.OrgID != note.OrgID {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okPredicateErr(ctx context.Context, session Session, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if !canDelete(session, note) {
		return errDenied
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnComparedWithAnArgument(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if note.OrgID != args.OrgID {
		return errDenied
	}
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnPredicateOnlyLogged(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if !canDelete(session, note) {
		log.Println("not the owner")
	}
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func vulnPredicateIsNoCheck(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	if !isArchived(note) {
		return errDenied
	}
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func okOnlyTouched(ctx context.Context, session Session, args Args) error {
	note := store.GetNote(ctx, args.ID)
	// ok: mcp-missing-object-authz-check-go
	return store.TouchNote(ctx, note.ID)
}

func okNotReadFromStorage(ctx context.Context, session Session, args Args) error {
	note := store.NewNote(ctx, args.ID)
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}
