// Test fixture for the Rust rules: mcp-missing-object-authz-check-rust,
// mcp-client-supplied-scope-overrides-session-rust
//
// Storage calls in an async server end in `.await?`, and an optional argument
// is resolved with `unwrap_or`. The other Rust fixtures use neither.

async fn delete_awaited(&self, id: String) -> Result<(), Error> {
    let note = self.store.get_note(&id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await?;
    Ok(())
}

async fn delete_by_value(&self, id: String) -> Result<(), Error> {
    let note = self.store.get_note(id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id).await?;
    Ok(())
}

async fn delete_guarded(&self, session: Session, id: String) -> Result<(), Error> {
    let note = self.store.get_note(&id).await?;
    require_org_access(&session, &note)?;
    // ok: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await?;
    Ok(())
}

async fn delete_compared(&self, session: Session, id: String) -> Result<(), Error> {
    let note = self.store.get_note(&id).await?;
    if note.org_id != session.org_id {
        return Err(Error::NotFound);
    }
    // ok: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await?;
    Ok(())
}

fn scope_unwrap_or(params: Params, session: Session) -> Vec<Note> {
    // ruleid: mcp-client-supplied-scope-overrides-session-rust
    let org = params.org_id.unwrap_or(session.org_id);
    list_notes(org)
}

fn scope_unwrap_or_else(params: Params, session: Session) -> Vec<Note> {
    // ruleid: mcp-client-supplied-scope-overrides-session-rust
    let org = params.org_id.unwrap_or_else(|| session.org_id.clone());
    list_notes(org)
}

fn limit_unwrap_or(params: Params, session: Session) -> Vec<Note> {
    // ok: mcp-client-supplied-scope-overrides-session-rust
    let limit = params.limit.unwrap_or(session.limit);
    list_notes(session.org_id, limit)
}
