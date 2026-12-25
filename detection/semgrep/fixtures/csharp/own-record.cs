// Test fixture for rule: mcp-unscoped-query-object-fetch-csharp
//
// The C# twin of java/OwnRecord.java. The rule looks at method parameters, so
// a session passed as a parameter used to count as a caller's id.
class OwnRecord
{
    public async Task<User> Own(Session session)
    {
        // ok: mcp-unscoped-query-object-fetch-csharp
        return await _db.Users.FindAsync(session.UserId);
    }

    public async Task<Note> RequestField(NoteRequest request)
    {
        // ruleid: mcp-unscoped-query-object-fetch-csharp
        return await _db.Notes.FindAsync(request.NoteId);
    }
}
