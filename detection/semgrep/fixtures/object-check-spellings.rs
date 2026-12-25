// Test fixture for rules: mcp-missing-object-authz-check-rust, mcp-client-supplied-scope-overrides-session-rust
//
// One case for each form the rules name: a borrowed and a moved id, each way to
// wait for the call or pass its error on, and each call that counts as the check.

fn vuln_plain_ref(&self, id: String) {
    let note = self.store.get_note(&id);
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id);
}

async fn vuln_awaited_try_ref(&self, id: String) {
    let note = self.store.get_note(&id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await?;
}

async fn vuln_awaited_last_ref(&self, id: String) {
    let note = self.store.get_note(&id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await
}

async fn vuln_awaited_ref(&self, id: String) {
    let note = self.store.get_note(&id).await;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id).await;
}

fn vuln_try_ref(&self, id: String) {
    let note = self.store.get_note(&id)?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id)?;
}

fn vuln_plain_value(&self, id: String) {
    let note = self.store.get_note(id);
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id);
}

async fn vuln_awaited_try_value(&self, id: String) {
    let note = self.store.get_note(id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id).await?;
}

async fn vuln_awaited_last_value(&self, id: String) {
    let note = self.store.get_note(id).await?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id).await
}

async fn vuln_awaited_value(&self, id: String) {
    let note = self.store.get_note(id).await;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id).await;
}

fn vuln_try_value(&self, id: String) {
    let note = self.store.get_note(id)?;
    // ruleid: mcp-missing-object-authz-check-rust
    self.store.delete_note(note.id)?;
}

async fn ok_guard_try(&self, session: Session, id: String) {
    let note = self.store.get_note(&id);
    check_access(&session, &note)?;
    // ok: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id);
}

async fn ok_guard_awaited(&self, session: Session, id: String) {
    let note = self.store.get_note(&id);
    check_access(&session, &note).await?;
    // ok: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id);
}

fn ok_only_touched(&self, id: String) {
    let note = self.store.get_note(&id);
    // ok: mcp-missing-object-authz-check-rust
    self.store.touch_note(&note.id);
}

fn ok_not_read_from_storage(&self, id: String) {
    let note = self.store.new_note(&id);
    // ok: mcp-missing-object-authz-check-rust
    self.store.delete_note(&note.id);
}

fn ok_not_a_lookup(&self, id: String, org_id: String) {
    // ok: mcp-client-supplied-scope-overrides-session-rust
    self.metrics.count(id, &org_id);
}
