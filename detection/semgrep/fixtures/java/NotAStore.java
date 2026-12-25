// Test fixture for rule: mcp-unscoped-query-object-fetch-java
//
// A method called findById on something that is not a repository.

class NotAStore {
    Icon icon(String id) {
        // ok: mcp-unscoped-query-object-fetch-java
        return icons.findById(id);
    }
}
