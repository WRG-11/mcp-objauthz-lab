# From vulnerability to detection

For someone auditing their own MCP server. Each row takes one kind of vulnerability and
links the exercise that shows it, the Semgrep rule that looks for it in code, the Sigma rule
that looks for it in a log, and a published case.

## Before you rely on it

- The same author wrote the vulnerable server, its call log, the attacks and the rules.
  A full score here shows that the parts fit together. It does not say how much the rules
  find on your server.
- Each scenario ran once, with one attack. A [wider run](../detection/README.md#the-call-log-and-its-sigma-rules)
  of the first eighteen scenarios missed 4 of 165 attacks and raised 8 false alarms in 416 permitted sequences.
- The rules in [wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules) are written for other
  products. On this lab's logs they found none of the attacks.
- The call log rules use this lab's field names. Your server has to write the same facts first.

## Vulnerabilities with an exercise

| Vulnerability | Exercise | Find in code | Find in the call log | Published example |
|---|---|---|---|---|
| Object fetched by id, owner never checked (CWE-639) | [S1](../challenges/s1.md), [S3](../challenges/s3.md), [S7](../challenges/s7.md), [S12](../challenges/s12.md) | [`mcp-missing-object-authz-check`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-batch-resolve-missing-per-item-scope-filter`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-unscoped-query-object-fetch`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-in-memory-store-without-caller-check-py`](../detection/semgrep/mcp-in-memory-store.yml), Python only | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [CVE-2026-54052](https://nvd.nist.gov/vuln/detail/CVE-2026-54052), [CVE-2026-70474](https://nvd.nist.gov/vuln/detail/CVE-2026-70474) |
| The request chooses the tenant (CWE-639) | [S2](../challenges/s2.md), [S6](../challenges/s6.md), [S8](../challenges/s8.md), [S13](../challenges/s13.md) | [`mcp-client-supplied-scope-overrides-session`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-write-parent-from-client-argument`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-resource-uri-variable-used-as-scope`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-token-scope-claim-overrides-session`](../detection/semgrep/mcp-object-authz.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [CVE-2026-9135](https://nvd.nist.gov/vuln/detail/CVE-2026-9135), [CVE-2026-54006](https://nvd.nist.gov/vuln/detail/CVE-2026-54006) |
| A wildcard value removes the tenant filter (CWE-639) | [S4](../challenges/s4.md) | [`mcp-wildcard-sentinel-scope-bypass`](../detection/semgrep/mcp-object-authz.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | none linked |
| The client can edit a share grant (CWE-639) | [S9](../challenges/s9.md) | [`mcp-missing-object-authz-check`](../detection/semgrep/mcp-object-authz.yml)<br>no rule of its own | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml)<br>a genuine grant fires too | none linked |
| Role or permission never checked (CWE-862, CWE-863) | [S5](../challenges/s5.md) | [`mcp-admin-named-tool-missing-role-check`](../detection/semgrep/mcp-object-authz.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [CVE-2026-69252](https://nvd.nist.gov/vuln/detail/CVE-2026-69252), [CVE-2026-59227](https://nvd.nist.gov/vuln/detail/CVE-2026-59227) |
| A header the client writes is trusted (CWE-290) | [S10](../challenges/s10.md), [S11](../challenges/s11.md) | [`mcp-authz-scope-from-request-header`](../detection/semgrep/mcp-object-authz.yml)<br>[`mcp-ratelimit-scope-from-forwarded-header`](../detection/semgrep/mcp-object-authz.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) (S10)<br>[`mcp-caller-uses-several-quota-keys`](../detection/sigma/mcp-caller-uses-several-quota-keys.yml) (S11) | [CVE-2025-71336](https://nvd.nist.gov/vuln/detail/CVE-2025-71336) |
| A write skips the scope of the key (CWE-862) | [S14](../challenges/s14.md) | not written | [`mcp-key-wrote-without-the-scope`](../detection/sigma/mcp-key-wrote-without-the-scope.yml) | [GHSA-43h8-3896-wqv5](https://github.com/pelican/panel/security/advisories/GHSA-43h8-3896-wqv5) |
| A stored secret comes back in the answer (CWE-200) | [S15](../challenges/s15.md) | [`mcp-tool-returns-stored-secret`](../detection/semgrep/mcp-secret-readback.yml) | [`mcp-call-returned-a-stored-secret`](../detection/sigma/mcp-call-returned-a-stored-secret.yml) | [GHSA-rvr2-7mqv-j3g9](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-rvr2-7mqv-j3g9) |
| The endpoint asks nobody who they are (CWE-306) | [S16](../challenges/s16.md) | [`mcp-http-endpoint-without-authentication`](../detection/semgrep/mcp-anonymous-endpoint.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [CVE-2026-5029](https://nvd.nist.gov/vuln/detail/CVE-2026-5029), [CVE-2026-50287](https://nvd.nist.gov/vuln/detail/CVE-2026-50287), [GHSA-63gr-g7jc-v8rg](https://github.com/advisories/GHSA-63gr-g7jc-v8rg) |
| A token issued for another service is accepted (CWE-863) | [S17](../challenges/s17.md) | [`mcp-token-audience-not-checked`](../detection/semgrep/mcp-token-audience.yml) | [`mcp-signed-token-issued-for-another-service`](../detection/sigma/mcp-signed-token-issued-for-another-service.yml) | [CVE-2026-70482](https://nvd.nist.gov/vuln/detail/CVE-2026-70482), [GHSA-w4fh-qvv9-3v23](https://github.com/advisories/GHSA-w4fh-qvv9-3v23) |
| A session is not bound to its owner (CWE-639) | [S18](../challenges/s18.md) | [`mcp-session-continued-without-owner-check`](../detection/semgrep/mcp-session-owner.yml) | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml)<br>a colleague of the same organization stays silent | [CVE-2026-12112](https://nvd.nist.gov/vuln/detail/CVE-2026-12112), [GHSA-fh3r-g96v-f578](https://github.com/advisories/GHSA-fh3r-g96v-f578) |
| A tool that was turned off still runs (CWE-862) | [S19](../challenges/s19.md) | not written | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [GHSA-cr22-wjx7-2w6m](https://github.com/advisories/GHSA-cr22-wjx7-2w6m) |
| The server's own key replaces a missing one (CWE-636) | [S20](../challenges/s20.md) | not written | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [GHSA-jxx9-px88-pj69](https://github.com/advisories/GHSA-jxx9-px88-pj69) |
| One caller's client serves everybody (CWE-488) | [S21](../challenges/s21.md) | not written | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml)<br>a colleague of the same organization stays silent | [GHSA-pjp5-fpmr-3349](https://github.com/advisories/GHSA-pjp5-fpmr-3349) |
| The check stands on one entrance only (CWE-424) | [S22](../challenges/s22.md) | not written | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [GHSA-5m6c-38r8-5w76](https://github.com/advisories/GHSA-5m6c-38r8-5w76) |
| A check lets through what it cannot read (CWE-862) | [S23](../challenges/s23.md) | not written | [`mcp-call-touches-another-orgs-record`](../detection/sigma/mcp-call-touches-another-orgs-record.yml) | [CVE-2026-137187](https://github.com/advisories/GHSA-5xhm-p3jx-2fmc) |

"Not written" means that no rule exists. For S14 a draft reported only correct code; the solutions
of S19 to S23 say what to search for by hand. The JavaScript rule is linked; versions for other languages are in
[`detection/README.md`](../detection/README.md).

## Rules for one product

These read ordinary web or application logs. They are useful if you run the product they name.

| Vulnerability | Rule for one product | What it matches |
|---|---|---|
| Object fetched by id, owner never checked | [flowise_oauth2_credential_workspace_scoping_missing](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1552.yml) | requests to the affected address; cannot tell a permitted one from an attack |
| The request chooses the tenant | [open_webui_calendar_event_destination_bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml) | requests to the affected address; cannot tell a permitted one from an attack |
| Role or permission never checked | [flowise_files_endpoint_missing_permission_check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml)<br>[open_webui_image_edit_permission_check_missing](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1548.yml) | requests to the affected address; cannot tell a permitted one from an attack |
| A header the client writes is trusted | [flowise_custom_mcp_header_spoof_rce](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml) | the forged header itself |
| The endpoint asks nobody who they are | [code_runner_mcp_unauth_run_code](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/observed_code_runner_mcp_unauth_run_code_t1059.yml)<br>[agenticmail_mcp_http_unauth_masterkey_tools](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml)<br>[gitlab_mcp_server_unauth_pat_abuse](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml)<br>[mcp_pinot_unauth_confused_deputy](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml)<br>[network_ai_empty_default_secret](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_network_ai_empty_default_secret_t1190.yml)<br>[ruflo_mcp_bridge_unauth_terminal_execute](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml) | calls to that product's own tools |
| A token issued for another service is accepted | [open_webui_oauth_token_exchange_audience_confusion](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/observed_open_webui_oauth_token_exchange_audience_confusion_t1528.yml) | requests to the affected address; cannot tell a permitted one from an attack |
| A session is not bound to its owner | [foreman_mcp_session_id_disclosure](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/lateral_movement/observed_foreman_mcp_session_id_disclosure_t1563.yml) | a session id written to the log |

## Vulnerabilities without an exercise

| Vulnerability | Exercise | Find in code | Find in logs | Published example |
|---|---|---|---|---|
| Path traversal (CWE-22) | not written | [`mcp-client-path-file-read-js`](../detection/semgrep/mcp-input-sinks.yml)<br>[`mcp-client-id-path-write-py`](../detection/semgrep/mcp-input-sinks.yml) | [whatsapp_mcp_bridge_path_traversal](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml) | [CVE-2026-46555](https://nvd.nist.gov/vuln/detail/CVE-2026-46555) |
| Server-side request forgery (CWE-918) | not written | [`mcp-caller-url-http-request-py`](../detection/semgrep/mcp-input-sinks.yml)<br>[`mcp-scheme-only-url-validation-go`](../detection/semgrep/mcp-input-sinks.yml) | [flyto2_sibling_modules_missing_ssrf_guard](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | [CVE-2026-67428](https://nvd.nist.gov/vuln/detail/CVE-2026-67428) |
| Code execution (CWE-94) | not written | [`mcp-dynamic-code-exec-py`](../detection/semgrep/mcp-input-sinks.yml) | [sglang_dumper_configure_eval](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/observed_sglang_dumper_configure_eval_t1059.yml) | [CVE-2026-111391](https://nvd.nist.gov/vuln/detail/CVE-2026-111391) |
| A raw SQL tool (CWE-89) | not written | not written | [t1005_mcp_db_sql_lfi_local_file_read](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1005_mcp_db_sql_lfi_local_file_read.yml)<br>[t1552_005_mcp_db_sql_ssrf_internal_metadata_target](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target.yml)<br>[t1565_mcp_db_sql_readonly_write_bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/impact/template_t1565_mcp_db_sql_readonly_write_bypass.yml) | none linked |
| OAuth sends the code to an unlisted address (CWE-601) | not written | not written | [t1528_mcp_oauth_authorize_unlisted_redirect](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1528_mcp_oauth_authorize_unlisted_redirect.yml) | [CVE-2026-72002](https://nvd.nist.gov/vuln/detail/CVE-2026-72002), [CVE-2026-92614](https://nvd.nist.gov/vuln/detail/CVE-2026-92614), [CVE-2026-142275](https://nvd.nist.gov/vuln/detail/CVE-2026-142275) |
| Prompt injection (CWE-1427) | not written | not visible in code | [mcp_kubernetes_log_injection_token_exfil](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1557.yml)<br>[kong_konnect_mcp_indirect_prompt_injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | [CVE-2026-47250](https://nvd.nist.gov/vuln/detail/CVE-2026-47250), [CVE-2026-13341](https://nvd.nist.gov/vuln/detail/CVE-2026-13341) |

## What happened when we ran it

Measured on 28 December 2026 with this lab at `9cf0b75`, wrg-sigma-rules at `b87c46f` and Semgrep
1.174.0, over HTTP on 127.0.0.1 with the MCP SDK's client. One scenario at a time was
vulnerable and the others were fixed. S23 was added on 1 January 2027 and is not in the table.

| Check | Vulnerable | Fixed |
|---|---|---|
| Semgrep, on a copy of `src/` without the scenario switches | 16 of 22 found | 0 of 22 false alarms |
| The lab's Sigma rules, on its call log | 22 of 22 found | 0 of 22 false alarms |
| The 415 wrg-sigma-rules, on the call log and on a full HTTP log | 0 of 22 found | 0 of 22 false alarms |

- Semgrep missed S14, S16 and S19 to S22. Only S16 has a rule. It stays silent because this
  server reads the caller's credentials and then does not refuse.
- The lab's Sigma rules also stayed silent on 27 ordinary calls.
- The copies without switches came from a script that is not in this repository. The source as
  it stands can be scanned with the command below; it reports 11 of the 23 scenarios, because the rules
  read a fix behind a switch as present.

```bash
semgrep --config detection/semgrep/ src/ --no-git-ignore
```

[`test/call-log.test.js`](../test/call-log.test.js) replays one attack per scenario and checks the
log line the Sigma rules read. Run it with `npm test`.

## What your server has to log

A web log shows who called and what they sent. It does not show who owns the record that came
back, so most of these attacks look like normal traffic. Write one line per call with the
caller, their organization and role, and the organization of every record returned or changed.
Take the last one from the answer or the write, not from reads: correct code may read a
foreign record and drop it. The fields and their limits are in
[the call log section](../detection/README.md#the-call-log-and-its-sigma-rules).
