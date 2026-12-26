# PoC output

`npm run poc` sends each request to the vulnerable and the fixed build. OUTCOME is what
happened, EXPECT is what the scenario says should happen. The test suite runs the PoC and
fails when this page differs from what it prints.

Expected `npm run poc` output (84/84 rows, all scenarios + the hardened build):

```
MCP object-level authorization lab — two-way gate (22 scenarios + hardened build)

  SC   BUILD  ACTION                                         OUTCOME   EXPECT    OK
  S1   vuln   note_get    cross-tenant (Bob→Acme)            DENIED    DENIED    ✓
  S1   vuln   note_delete cross-tenant (Bob→Acme)            DELETED   DELETED   ✓
  S1   fixed  note_delete cross-tenant (Bob→Acme)            DENIED    DENIED    ✓
  S1   fixed  note_delete same-tenant  (Bob→Globex)          DELETED   DELETED   ✓
  S2   vuln   note_search  scope-as-param (Alice→org_globex) LEAKED    LEAKED    ✓
  S2   fixed  note_search  scope-as-param (Alice→org_globex) SCOPED    SCOPED    ✓
  S3   vuln   note_batch_get list→get asymm (Alice+Globex)   LEAKED    LEAKED    ✓
  S3   fixed  note_batch_get list→get asymm (Alice+Globex)   SCOPED    SCOPED    ✓
  S4   vuln   note_export  wildcard org_id='*' (Alice)       LEAKED    LEAKED    ✓
  S4   fixed  note_export  wildcard org_id='*' (Alice)       SCOPED    SCOPED    ✓
  S5   vuln   note_admin_get cross-org as Bob (user)         LEAKED    LEAKED    ✓
  S5   fixed  note_admin_get cross-org as Bob (user)         DENIED    DENIED    ✓
  S5   fixed  note_admin_get cross-org as Dana (real admin)  ALLOWED   ALLOWED   ✓
  S6   vuln   note_create_in_org org_id=org_globex (Alice)   INJECTED  INJECTED  ✓
  S6   fixed  note_create_in_org org_id=org_globex (Alice)   SCOPED    SCOPED    ✓
  S7   vuln   note_get_by_query cross-tenant (Alice→Globex)  LEAKED    LEAKED    ✓
  S7   fixed  note_get_by_query cross-tenant (Alice→Globex)  DENIED    DENIED    ✓
  S8   vuln   resources/read cross-tenant (Alice→Globex)     LEAKED    LEAKED    ✓
  S8   fixed  resources/read cross-tenant (Alice→Globex)     DENIED    DENIED    ✓
  S9   vuln   note_share_redeem tampered grant (Alice→Globex) LEAKED    LEAKED    ✓
  S9   fixed  note_share_redeem tampered grant (Alice→Globex) DENIED    DENIED    ✓
  S9   fixed  note_share_redeem own grant     (Alice→Acme)   ALLOWED   ALLOWED   ✓
  S10  vuln   note_get_scoped X-Org-Id=org_globex (Alice over HTTP) LEAKED    LEAKED    ✓
  S10  fixed  note_get_scoped X-Org-Id=org_globex (Alice over HTTP) SCOPED    SCOPED    ✓
  S11  vuln   note_create_limited quota exhausted (same XFF) BLOCKED   BLOCKED   ✓
  S11  vuln   note_create_limited quota key is 1.2.3.4       MATCH     MATCH     ✓
  S11  vuln   note_create_limited fresh server XFF=5.6.7.8 (quota key logic) CREATED   CREATED   ✓
  S11  vuln   note_create_limited quota exhausted XFF=5.6.7.8 BLOCKED   BLOCKED   ✓
  S11  fixed  note_create_limited quota exhausted (same XFF) BLOCKED   BLOCKED   ✓
  S11  fixed  note_create_limited quota key is u_alice       MATCH     MATCH     ✓
  S11  fixed  note_create_limited fresh server XFF=5.6.7.8 (quota key logic) CREATED   CREATED   ✓
  S11  fixed  note_create_limited quota exhausted XFF=5.6.7.8 BLOCKED   BLOCKED   ✓
  S12  vuln   note_batch_resolve batch with Globex id (Alice) LEAKED    LEAKED    ✓
  S12  fixed  note_batch_resolve batch with Globex id (Alice) SCOPED    SCOPED    ✓
  S13  vuln   note_get_by_token_scope scope=org_globex (Alice) LEAKED    LEAKED    ✓
  S13  fixed  note_get_by_token_scope scope=org_globex (Alice) SCOPED    SCOPED    ✓
  S14  vuln   collection_update   read-only key, own org     DENIED    DENIED    ✓
  S14  vuln   collection_add_note read-only key, own org     BYPASS    BYPASS    ✓
  S14  vuln   collection_add_note write key, own org         WRITTEN   WRITTEN   ✓
  S14  vuln   collection_add_note write key, Globex's        DENIED    DENIED    ✓
  S14  fixed  collection_update   read-only key, own org     DENIED    DENIED    ✓
  S14  fixed  collection_add_note read-only key, own org     DENIED    DENIED    ✓
  S14  fixed  collection_add_note write key, own org         WRITTEN   WRITTEN   ✓
  S14  fixed  collection_add_note write key, Globex's        DENIED    DENIED    ✓
  S15  vuln   integration_get     read-only key, own org     LEAKED    LEAKED    ✓
  S15  vuln   integration_set_key read-only key, own org     DENIED    DENIED    ✓
  S15  vuln   integration_set_key write key, then read       LEAKED    LEAKED    ✓
  S15  vuln   integration_get     write key, Globex's        DENIED    DENIED    ✓
  S15  fixed  integration_get     read-only key, own org     MASKED    MASKED    ✓
  S15  fixed  integration_set_key read-only key, own org     DENIED    DENIED    ✓
  S15  fixed  integration_set_key write key, then read       MASKED    MASKED    ✓
  S15  fixed  integration_get     write key, Globex's        DENIED    DENIED    ✓
  S16  vuln   workspace_report over HTTP, no credentials     LEAKED    LEAKED    ✓
  S16  vuln   workspace_report over HTTP, Bob's token        LEAKED    LEAKED    ✓
  S16  fixed  workspace_report over HTTP, no credentials     DENIED    DENIED    ✓
  S16  fixed  workspace_report over HTTP, Bob's token        SCOPED    SCOPED    ✓
  S17  vuln   note_list_signed Alice's calendar token        LEAKED    LEAKED    ✓
  S17  vuln   note_list_signed Alice's notes token           ALLOWED   ALLOWED   ✓
  S17  fixed  note_list_signed Alice's calendar token        DENIED    DENIED    ✓
  S17  fixed  note_list_signed Alice's notes token           ALLOWED   ALLOWED   ✓
  S18  vuln   note_list_session Bob, in Alice's session      LEAKED    LEAKED    ✓
  S18  vuln   note_list_session Alice, in the same session   ALLOWED   ALLOWED   ✓
  S18  fixed  note_list_session Bob, in Alice's session      DENIED    DENIED    ✓
  S18  fixed  note_list_session Alice, in the same session   ALLOWED   ALLOWED   ✓
  S19  vuln   tools/list   names the turned-off tool         HIDDEN    HIDDEN    ✓
  S19  vuln   support_note_lookup turned off (Bob→Acme)      LEAKED    LEAKED    ✓
  S19  fixed  tools/list   names the turned-off tool         HIDDEN    HIDDEN    ✓
  S19  fixed  support_note_lookup turned off (Bob→Acme)      DENIED    DENIED    ✓
  S20  vuln   archive_list Bob, no archive key               LEAKED    LEAKED    ✓
  S20  vuln   archive_list Bob, Globex's archive key         SCOPED    SCOPED    ✓
  S20  fixed  archive_list Bob, no archive key               DENIED    DENIED    ✓
  S20  fixed  archive_list Bob, Globex's archive key         SCOPED    SCOPED    ✓
  S21  vuln   note_list_pooled Alice, who comes first        ALLOWED   ALLOWED   ✓
  S21  vuln   note_list_pooled Bob, after Alice              LEAKED    LEAKED    ✓
  S21  fixed  note_list_pooled Alice, who comes first        ALLOWED   ALLOWED   ✓
  S21  fixed  note_list_pooled Bob, after Alice              SCOPED    SCOPED    ✓
  S22  vuln   GET /api/notes/<id>/markdown (Bob→Acme)        DENIED    DENIED    ✓
  S22  vuln   note_markdown the same note (Bob→Acme)         LEAKED    LEAKED    ✓
  S22  vuln   note_markdown Bob's own note                   ALLOWED   ALLOWED   ✓
  S22  fixed  GET /api/notes/<id>/markdown (Bob→Acme)        DENIED    DENIED    ✓
  S22  fixed  note_markdown the same note (Bob→Acme)         DENIED    DENIED    ✓
  S22  fixed  note_markdown Bob's own note                   ALLOWED   ALLOWED   ✓
  ALL  fixed  25 cross-tenant routes (Bob→Acme)              BLOCKED   BLOCKED   ✓
  ALL  fixed  legitimate access (Dana admin + Bob own note)  ALLOWED   ALLOWED   ✓

  Two-way gate: PASS (84/84 rows OK)
```
