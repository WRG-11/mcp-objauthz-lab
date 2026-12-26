# S6 in a test file. A test makes its own tenants, so nobody chose this key from outside.
# The same call in a source file is reported: see write-parent-from-client-argument.py.
def seed(org_id, title):
    # ok: mcp-write-parent-from-client-argument-py
    return store.create(org_id=org_id, title=title)
