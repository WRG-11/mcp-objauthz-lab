# Test fixture for rule: mcp-missing-object-authz-check
#
# A check imported under another name is the same check. A call whose own name
# only sounds like one is not: `check_scope` here is any function of the module.
from pantry.guards import require_ownership as keep_out
from pantry.guards import check_scope
from pantry import guards


@mcp.tool()
def fixed_alias(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    keep_out(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_module_call(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.require_ownership(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def vuln_name_only(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    check_scope(caller, "recipes:read")
    # ruleid: mcp-missing-object-authz-check
    return recipe


# Every guard name through its module, plain and awaited.
@mcp.tool()
def fixed_module_require_org_access(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.require_org_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_require_org_access_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.require_org_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_require_ownership_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.require_ownership(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_module_require_access(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.require_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_require_access_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.require_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_module_check_access(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.check_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_check_access_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.check_access(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_module_check_ownership(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.check_ownership(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_check_ownership_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.check_ownership(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
def fixed_module_assert_owner(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    guards.assert_owner(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe


@mcp.tool()
async def fixed_module_assert_owner_awaited(recipe_id: str):
    caller = resolve_caller()
    recipe = kitchen.get_recipe(recipe_id)
    await guards.assert_owner(caller, recipe)
    # ok: mcp-missing-object-authz-check
    return recipe
