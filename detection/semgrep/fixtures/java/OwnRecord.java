// Test fixture for rule: mcp-unscoped-query-object-fetch-java
//
// The caller's own record is fetched by the session's own id, so there is no
// tenant key to be missing.
class OwnRecord {
  Object ownRecord(Session session) {
    // ok: mcp-unscoped-query-object-fetch-java
    return userRepository.findById(session.userId());
  }

  Object ownRecordGetter(Session session) {
    // ok: mcp-unscoped-query-object-fetch-java
    return userRepository.findById(session.getUserId());
  }

  Object ownRecordPrincipal(Principal principal) {
    // ok: mcp-unscoped-query-object-fetch-java
    return userRepository.findById(principal.getId());
  }

  Object requestField(NoteRequest request) {
    // ruleid: mcp-unscoped-query-object-fetch-java
    return noteRepository.findById(request.noteId());
  }

  // Not an identity field: the session only remembers which note was opened.
  Object lastViewed(Session session) {
    // ruleid: mcp-unscoped-query-object-fetch-java
    return noteRepository.findById(session.lastViewedNoteId());
  }
}
