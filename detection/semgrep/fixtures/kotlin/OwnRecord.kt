// Test fixture for rule: mcp-unscoped-query-object-fetch-kotlin
//
// The Kotlin twin of java/OwnRecord.java.
class OwnRecord {
    fun ownRecord(session: Session): Any? {
        // ok: mcp-unscoped-query-object-fetch-kotlin
        return userRepository.findById(session.userId)
    }

    suspend fun requestField(request: NoteRequest): Any? {
        // ruleid: mcp-unscoped-query-object-fetch-kotlin
        return noteRepository.findById(request.noteId)
    }
}
