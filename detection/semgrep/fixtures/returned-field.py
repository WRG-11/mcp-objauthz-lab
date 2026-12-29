# Test fixture for rule: mcp-missing-object-authz-check
#
# The handler returns one field of the object instead of the object. Two of the
# cases do call a check: one drops its answer, one only writes it to a log.


@mcp.tool()
def vuln_field(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def vuln_answer_dropped(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    can_read(caller, recipe)
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def vuln_answer_logged(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if not can_read(caller, recipe):
        log.warning("recipe %s read from another team", recipe_id)
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
async def vuln_awaited_field(recipe_id: str) -> str:
    caller = await resolve_caller()
    recipe = await kitchen.get_recipe(recipe_id)
    # ruleid: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def fixed_answer_used(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if not can_read(caller, recipe):
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe.steps


@mcp.tool()
def fixed_logged_and_refused(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    if not can_read(caller, recipe):
        log.warning("recipe %s read from another team", recipe_id)
        raise PermissionError("not yours")
    # ok: mcp-missing-object-authz-check
    return recipe.steps


# No caller was resolved: this may be a helper that a checked handler calls.
def ok_no_caller(recipe_id: str) -> str:
    recipe = kitchen.get_recipe(recipe_id)
    # ok: mcp-missing-object-authz-check
    return recipe.steps


# An existence, count or state field tells the caller nothing of the content.
@mcp.tool()
def ok_state_field(recipe_id: str) -> str:
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    # ok: mcp-missing-object-authz-check
    return recipe.status
