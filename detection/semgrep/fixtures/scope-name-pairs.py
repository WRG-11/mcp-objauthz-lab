# Test fixture for rules: mcp-missing-object-authz-check,
# mcp-batch-resolve-missing-per-item-scope-filter-py
#
# The object and the caller keep the same scope under different names.
# Two short groups count as one name each: the tenant (org, organization,
# tenant, workspace) and the person (owner, user, author, created_by).


@mcp.tool()
def fixed_tenant_names(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.workspace_id != caller.org_id:
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_person_names(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe is None or recipe.author_id != caller.user_id:
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def fixed_caller_first(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if caller.user_id != recipe.owner_id:
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe


# A person is not a tenant: this comparison can never be right.
@mcp.tool()
def vuln_person_against_tenant(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.owner_id != caller.org_id:
        raise PermissionError("not yours")
    # ruleid: mcp-missing-object-authz-check
    return recipe


# Two records that agree with each other say nothing about the caller.
@mcp.tool()
def vuln_another_record_decides(recipe_id: str, menu_id: str) -> str:
    caller = resolve_caller()
    menu = kitchen.open_menu(menu_id)
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.owner_id != menu.user_id:
        raise PermissionError("not yours")
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


# The other side is what the client sent, so the client answers for itself.
@mcp.tool()
def vuln_argument_decides(recipe_id: str, user_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.owner_id != user_id:
        raise PermissionError("not yours")
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def vuln_argument_object_decides(params):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(params.recipe_id)
    if recipe.owner_id != params.user_id:
        raise PermissionError("not yours")
    # ruleid: mcp-missing-object-authz-check
    return recipe


# Two objects of the store are compared; the caller is not part of it.
@mcp.tool()
def vuln_other_object(recipe_id: str, menu_id: str):
    caller = resolve_caller()
    menu = kitchen.get_menu(menu_id)
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.owner_id != menu.author_id:
        raise PermissionError("not on this menu")
    # ruleid: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def vuln_only_logged(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.workspace_id != caller.org_id:
        log.warning("recipe read from another team")
    # ruleid: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_batch_assigned(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r is not None and r.workspace_id == caller.org_id]


@mcp.tool()
def fixed_batch_generator(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return titles(r for r in found if r is not None and r.workspace_id == caller.org_id)


@mcp.tool()
def fixed_batch_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [r for r in [kitchen.get_recipe(i) for i in recipe_ids] if caller.user_id == r.owner_id]


@mcp.tool()
def vuln_batch_only_missing_rows(recipe_ids: list[str]):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return titles(r for r in found if r is not None)


@mcp.tool()
def vuln_batch_argument_decides(params):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in params.recipe_ids]
    return [r for r in found if r.workspace_id == params.org_id]


@mcp.tool()
def vuln_batch_person_against_tenant(recipe_ids: list[str]):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.owner_id == caller.org_id]


# Another tenant's recipe asks for the admin role; the branch refuses by calling it.
@mcp.tool()
def fixed_admin_for_foreign(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.workspace_id != caller.org_id:
        require_admin_role(caller)
    # ok: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def vuln_admin_for_drafts_only(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if recipe.kind != "draft":
        require_admin_role(caller)
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def fixed_member_helper(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if not is_kitchen_member(caller, recipe):
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def fixed_batch_tenant(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.workspace_id == caller.org_id]


@mcp.tool()
def fixed_batch_tenant_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [r for r in [kitchen.get_recipe(i) for i in recipe_ids] if r.workspace_id == caller.org_id]


@mcp.tool()
def fixed_batch_tenant_caller_first(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if caller.org_id == r.workspace_id]


@mcp.tool()
def fixed_batch_tenant_caller_first_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [r for r in [kitchen.get_recipe(i) for i in recipe_ids] if caller.org_id == r.workspace_id]


@mcp.tool()
def fixed_batch_person(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.owner_id == caller.user_id]


@mcp.tool()
def fixed_batch_person_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [r for r in [kitchen.get_recipe(i) for i in recipe_ids] if r.owner_id == caller.user_id]


@mcp.tool()
def fixed_batch_person_caller_first(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if caller.user_id == r.owner_id]


@mcp.tool()
def fixed_batch_person_caller_first_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return [r for r in [kitchen.get_recipe(i) for i in recipe_ids] if caller.user_id == r.owner_id]


@mcp.tool()
def vuln_batch_person_from_argument(params):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in params.recipe_ids]
    return [r for r in found if r.owner_id == params.user_id]


# A generator in its own parentheses is another node than `titles(r for r in ...)`.
@mcp.tool()
def fixed_batch_generator(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return titles((r for r in found if r.workspace_id == caller.org_id))


@mcp.tool()
def fixed_batch_generator_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return titles((r for r in [kitchen.get_recipe(i) for i in recipe_ids] if r.workspace_id == caller.org_id))


@mcp.tool()
def fixed_batch_generator_caller_first(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return titles((r for r in found if caller.org_id == r.workspace_id))


@mcp.tool()
def fixed_batch_generator_caller_first_nested(recipe_ids: list[str]):
    caller = resolve_caller()
    # ok: mcp-batch-resolve-missing-per-item-scope-filter-py
    return titles((r for r in [kitchen.get_recipe(i) for i in recipe_ids] if caller.org_id == r.workspace_id))


@mcp.tool()
def vuln_batch_generator_drops_missing(recipe_ids: list[str]):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return titles((r for r in found if r is not None))


@mcp.tool()
def vuln_batch_another_record_decides(recipe_ids: list[str], menu_id: str):
    caller = resolve_caller()
    menu = kitchen.open_menu(menu_id)
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.owner_id == menu.user_id]


@mcp.tool()
def vuln_batch_person_against_tenant(recipe_ids: list[str]):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.owner_id == caller.org_id]


@mcp.tool()
def vuln_batch_tenant_against_person(recipe_ids: list[str]):
    caller = resolve_caller()
    # ruleid: mcp-batch-resolve-missing-per-item-scope-filter-py
    found = [kitchen.get_recipe(i) for i in recipe_ids]
    return [r for r in found if r.workspace_id == caller.user_id]
