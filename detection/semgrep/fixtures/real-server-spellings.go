// Test fixture for the Go rules: mcp-missing-object-authz-check-go,
// mcp-client-supplied-scope-overrides-session-go,
// mcp-unscoped-query-object-fetch-go
//
// Go storage calls take a context and return an error next to the object, and
// a GORM query binds the tenant in a Where call of its own. The other Go
// fixtures use neither.

package fixtures

func deleteWithError(ctx context.Context, args Args) error {
	session, err := resolveSession(ctx, args.Token)
	note, err := store.GetNote(ctx, args.ID)
	if err != nil {
		return err
	}
	// ruleid: mcp-missing-object-authz-check-go
	err = store.DeleteNote(ctx, note.ID)
	return err
}

func deleteWithErrorReturned(ctx context.Context, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if err != nil {
		return err
	}
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func deleteWithErrorInIf(ctx context.Context, args Args) error {
	note, err := store.GetNote(ctx, args.ID)
	if err != nil {
		return err
	}
	// ruleid: mcp-missing-object-authz-check-go
	if err := store.DeleteNote(ctx, note.ID); err != nil {
		return err
	}
	return nil
}

func deleteGuarded(ctx context.Context, args Args) error {
	session, err := resolveSession(ctx, args.Token)
	note, err := store.GetNote(ctx, args.ID)
	if err != nil {
		return err
	}
	if err := requireOrgAccess(session, note); err != nil {
		return err
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func deleteCompared(ctx context.Context, args Args) error {
	session, err := resolveSession(ctx, args.Token)
	note, err := store.GetNote(ctx, args.ID)
	if err != nil {
		return err
	}
	if note.OrgID != session.OrgID {
		return errNotFound
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func deleteComparedLogOnly(ctx context.Context, args Args) error {
	session, err := resolveSession(ctx, args.Token)
	note, err := store.GetNote(ctx, args.ID)
	if note.OrgID != session.OrgID {
		log.Println("scope mismatch")
	}
	// ruleid: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func deleteCanAccess(ctx context.Context, args Args) error {
	session, err := resolveSession(ctx, args.Token)
	note, err := store.GetNote(ctx, args.ID)
	if !canAccess(session, note) {
		return errNotFound
	}
	// ok: mcp-missing-object-authz-check-go
	return store.DeleteNote(ctx, note.ID)
}

func scopeFromArgument(args Args, session *Session) []Note {
	orgID := session.OrgID
	// ruleid: mcp-client-supplied-scope-overrides-session-go
	if args.OrgID != "" {
		orgID = args.OrgID
	}
	return store.List(orgID)
}

func scopeFromOr(args Args, session *Session) []Note {
	// ruleid: mcp-client-supplied-scope-overrides-session-go
	return store.List(cmp.Or(args.OrgID, session.OrgID))
}

func pageFromArgument(args Args, session *Session) []Note {
	limit := session.Limit
	// ok: mcp-client-supplied-scope-overrides-session-go
	if args.Limit != "" {
		limit = args.Limit
	}
	return store.List(session.OrgID, limit)
}

func fetchUnscoped(id string) {
	var n Note
	// ruleid: mcp-unscoped-query-object-fetch-go
	db.First(&n, id)
}

// The filter is there, and it is not a tenant.
func fetchOtherFilter(id string) {
	var n Note
	// ruleid: mcp-unscoped-query-object-fetch-go
	db.Where("archived = ?", false).First(&n, id)
}

func fetchScoped(session *Session, id string) {
	var n Note
	// ok: mcp-unscoped-query-object-fetch-go
	db.Where("org_id = ?", session.OrgID).First(&n, id)
}

func fetchScopedChain(ctx context.Context, session *Session, id string) {
	var n Note
	// ok: mcp-unscoped-query-object-fetch-go
	db.WithContext(ctx).Where("archived = ? AND tenant_id = ?", false, session.TenantID).Preload("Tags").First(&n, id)
}

func fetchScopedStruct(session *Session, id string) {
	var n Note
	// ok: mcp-unscoped-query-object-fetch-go
	db.Where(&Note{OrgID: session.OrgID}).First(&n, id)
}

func fetchOwnRecord(session *Session) {
	var u User
	// ok: mcp-unscoped-query-object-fetch-go
	db.First(&u, session.UserID)
}
