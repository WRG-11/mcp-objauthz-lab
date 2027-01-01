# PoC output

`npm run poc` sends each request to the vulnerable and the fixed build. OUTCOME is what
happened, EXPECT is what the scenario says should happen. The test suite runs the PoC and
fails when this page differs from what it prints.

Expected `npm run poc` output (90/90 rows, all scenarios + the hardened build):

```
MCP object-level authorization lab, two-way gate (23 scenarios + hardened build)

  SC   BUILD  ACTION                                         OUTCOME   EXPECT    OK
  S1   vuln   note_get    cross-tenant (Bob→Acme)            DENIED    DENIED    yes
  S1   vuln   note_delete cross-tenant (Bob→Acme)            DELETED   DELETED   yes
  S1   fixed  note_delete cross-tenant (Bob→Acme)            DENIED    DENIED    yes
  S1   fixed  note_delete same-tenant  (Bob→Globex)          DELETED   DELETED   yes
  S2   vuln   note_search  scope-as-param (Alice→org_globex) LEAKED    LEAKED    yes
  S2   fixed  note_search  scope-as-param (Alice→org_globex) SCOPED    SCOPED    yes
  S3   vuln   note_batch_get list→get asymm (Alice+Globex)   LEAKED    LEAKED    yes
  S3   fixed  note_batch_get list→get asymm (Alice+Globex)   SCOPED    SCOPED    yes
  S4   vuln   note_export  wildcard org_id='*' (Alice)       LEAKED    LEAKED    yes
  S4   fixed  note_export  wildcard org_id='*' (Alice)       SCOPED    SCOPED    yes
  S5   vuln   note_admin_get cross-org as Bob (user)         LEAKED    LEAKED    yes
  S5   fixed  note_admin_get cross-org as Bob (user)         DENIED    DENIED    yes
  S5   fixed  note_admin_get cross-org as Dana (real admin)  ALLOWED   ALLOWED   yes
  S6   vuln   note_create_in_org org_id=org_globex (Alice)   INJECTED  INJECTED  yes
  S6   fixed  note_create_in_org org_id=org_globex (Alice)   SCOPED    SCOPED    yes
  S7   vuln   note_get_by_query cross-tenant (Alice→Globex)  LEAKED    LEAKED    yes
  S7   fixed  note_get_by_query cross-tenant (Alice→Globex)  DENIED    DENIED    yes
  S8   vuln   resources/read cross-tenant (Alice→Globex)     LEAKED    LEAKED    yes
  S8   fixed  resources/read cross-tenant (Alice→Globex)     DENIED    DENIED    yes
  S9   vuln   note_share_redeem tampered grant (Alice→Globex) LEAKED    LEAKED    yes
  S9   fixed  note_share_redeem tampered grant (Alice→Globex) DENIED    DENIED    yes
  S9   fixed  note_share_redeem own grant     (Alice→Acme)   ALLOWED   ALLOWED   yes
  S10  vuln   note_get_scoped X-Org-Id=org_globex (Alice over HTTP) LEAKED    LEAKED    yes
  S10  fixed  note_get_scoped X-Org-Id=org_globex (Alice over HTTP) SCOPED    SCOPED    yes
  S11  vuln   note_create_limited quota exhausted (same XFF) BLOCKED   BLOCKED   yes
  S11  vuln   note_create_limited quota key is 1.2.3.4       MATCH     MATCH     yes
  S11  vuln   note_create_limited fresh server XFF=5.6.7.8 (quota key logic) CREATED   CREATED   yes
  S11  vuln   note_create_limited quota exhausted XFF=5.6.7.8 BLOCKED   BLOCKED   yes
  S11  fixed  note_create_limited quota exhausted (same XFF) BLOCKED   BLOCKED   yes
  S11  fixed  note_create_limited quota key is u_alice       MATCH     MATCH     yes
  S11  fixed  note_create_limited fresh server XFF=5.6.7.8 (quota key logic) CREATED   CREATED   yes
  S11  fixed  note_create_limited quota exhausted XFF=5.6.7.8 BLOCKED   BLOCKED   yes
  S12  vuln   note_batch_resolve batch with Globex id (Alice) LEAKED    LEAKED    yes
  S12  fixed  note_batch_resolve batch with Globex id (Alice) SCOPED    SCOPED    yes
  S13  vuln   note_get_by_token_scope scope=org_globex (Alice) LEAKED    LEAKED    yes
  S13  fixed  note_get_by_token_scope scope=org_globex (Alice) SCOPED    SCOPED    yes
  S14  vuln   collection_update   read-only key, own org     DENIED    DENIED    yes
  S14  vuln   collection_add_note read-only key, own org     BYPASS    BYPASS    yes
  S14  vuln   collection_add_note write key, own org         WRITTEN   WRITTEN   yes
  S14  vuln   collection_add_note write key, Globex's        DENIED    DENIED    yes
  S14  fixed  collection_update   read-only key, own org     DENIED    DENIED    yes
  S14  fixed  collection_add_note read-only key, own org     DENIED    DENIED    yes
  S14  fixed  collection_add_note write key, own org         WRITTEN   WRITTEN   yes
  S14  fixed  collection_add_note write key, Globex's        DENIED    DENIED    yes
  S15  vuln   integration_get     read-only key, own org     LEAKED    LEAKED    yes
  S15  vuln   integration_set_key read-only key, own org     DENIED    DENIED    yes
  S15  vuln   integration_set_key write key, then read       LEAKED    LEAKED    yes
  S15  vuln   integration_get     write key, Globex's        DENIED    DENIED    yes
  S15  fixed  integration_get     read-only key, own org     MASKED    MASKED    yes
  S15  fixed  integration_set_key read-only key, own org     DENIED    DENIED    yes
  S15  fixed  integration_set_key write key, then read       MASKED    MASKED    yes
  S15  fixed  integration_get     write key, Globex's        DENIED    DENIED    yes
  S16  vuln   workspace_report over HTTP, no credentials     LEAKED    LEAKED    yes
  S16  vuln   workspace_report over HTTP, Bob's token        LEAKED    LEAKED    yes
  S16  fixed  workspace_report over HTTP, no credentials     DENIED    DENIED    yes
  S16  fixed  workspace_report over HTTP, Bob's token        SCOPED    SCOPED    yes
  S17  vuln   note_list_signed Alice's calendar token        LEAKED    LEAKED    yes
  S17  vuln   note_list_signed Alice's notes token           ALLOWED   ALLOWED   yes
  S17  fixed  note_list_signed Alice's calendar token        DENIED    DENIED    yes
  S17  fixed  note_list_signed Alice's notes token           ALLOWED   ALLOWED   yes
  S18  vuln   note_list_session Bob, in Alice's session      LEAKED    LEAKED    yes
  S18  vuln   note_list_session Alice, in the same session   ALLOWED   ALLOWED   yes
  S18  fixed  note_list_session Bob, in Alice's session      DENIED    DENIED    yes
  S18  fixed  note_list_session Alice, in the same session   ALLOWED   ALLOWED   yes
  S19  vuln   tools/list   names the turned-off tool         HIDDEN    HIDDEN    yes
  S19  vuln   support_note_lookup turned off (Bob→Acme)      LEAKED    LEAKED    yes
  S19  fixed  tools/list   names the turned-off tool         HIDDEN    HIDDEN    yes
  S19  fixed  support_note_lookup turned off (Bob→Acme)      DENIED    DENIED    yes
  S20  vuln   archive_list Bob, no archive key               LEAKED    LEAKED    yes
  S20  vuln   archive_list Bob, Globex's archive key         SCOPED    SCOPED    yes
  S20  fixed  archive_list Bob, no archive key               DENIED    DENIED    yes
  S20  fixed  archive_list Bob, Globex's archive key         SCOPED    SCOPED    yes
  S21  vuln   note_list_pooled Alice, who comes first        ALLOWED   ALLOWED   yes
  S21  vuln   note_list_pooled Bob, after Alice              LEAKED    LEAKED    yes
  S21  fixed  note_list_pooled Alice, who comes first        ALLOWED   ALLOWED   yes
  S21  fixed  note_list_pooled Bob, after Alice              SCOPED    SCOPED    yes
  S22  vuln   GET /api/notes/<id>/markdown (Bob→Acme)        DENIED    DENIED    yes
  S22  vuln   note_markdown the same note (Bob→Acme)         LEAKED    LEAKED    yes
  S22  vuln   note_markdown Bob's own note                   ALLOWED   ALLOWED   yes
  S22  fixed  GET /api/notes/<id>/markdown (Bob→Acme)        DENIED    DENIED    yes
  S22  fixed  note_markdown the same note (Bob→Acme)         DENIED    DENIED    yes
  S22  fixed  note_markdown Bob's own note                   ALLOWED   ALLOWED   yes
  S23  vuln   notes_api_get /orgs/<Globex>/notes/<id> (own)  ALLOWED   ALLOWED   yes
  S23  vuln   notes_api_get /orgs/<Acme>/notes/<id> (Bob)    DENIED    DENIED    yes
  S23  vuln   notes_api_get /notes/<id> (Bob→Acme)           LEAKED    LEAKED    yes
  S23  fixed  notes_api_get /orgs/<Globex>/notes/<id> (own)  ALLOWED   ALLOWED   yes
  S23  fixed  notes_api_get /orgs/<Acme>/notes/<id> (Bob)    DENIED    DENIED    yes
  S23  fixed  notes_api_get /notes/<id> (Bob→Acme)           DENIED    DENIED    yes
  ALL  fixed  26 cross-tenant routes (Bob→Acme)              BLOCKED   BLOCKED   yes
  ALL  fixed  legitimate access (Dana admin + Bob own note)  ALLOWED   ALLOWED   yes

  Two-way gate: PASS (90/90 rows OK)
```
