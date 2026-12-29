// Test fixture for rule: mcp-missing-object-authz-check
//
// The JavaScript twin of scope-name-pairs.py.

function fixedTenantNames({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.workspaceId !== caller.orgId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedPersonNames({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (!recipe || caller.userId !== recipe.ownerId) {
    throw new Error("not yours");
  }
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function vulnPersonAgainstTenant({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.ownerId !== caller.orgId) throw new Error("not yours");
  // ruleid: mcp-missing-object-authz-check
  return recipe;
}

function vulnArgumentDecides(args) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(args.recipeId);
  if (recipe.ownerId !== args.userId) throw new Error("not yours");
  // ruleid: mcp-missing-object-authz-check
  return recipe;
}

// Two records that agree with each other say nothing about the caller.
function vulnAnotherRecordDecides({ recipeId, menuId }) {
  const caller = resolveCaller();
  const menu = kitchen.openMenu(menuId);
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.ownerId !== menu.userId) throw new Error("not yours");
  // ruleid: mcp-missing-object-authz-check
  return recipe;
}

function fixedAdminForForeign({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.orgId !== caller.orgId) requireAdminRole(caller);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedMemberHelper({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (!isKitchenMember(caller, recipe)) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

// Every operator, with the record or the caller on the left.
function fixedTenantStrict({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.workspaceId !== caller.orgId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedTenantStrictCallerFirst({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (caller.orgId !== recipe.workspaceId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedTenantLoose({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.workspaceId != caller.orgId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedTenantLooseCallerFirst({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (caller.orgId != recipe.workspaceId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedPersonStrict({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.ownerId !== caller.userId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedPersonStrictCallerFirst({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (caller.userId !== recipe.ownerId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedPersonLoose({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.ownerId != caller.userId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedPersonLooseCallerFirst({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (caller.userId != recipe.ownerId) throw new Error("not yours");
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function vulnPersonOnlyLogged({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (recipe.ownerId !== caller.userId) log.warn("someone else's recipe");
  // ruleid: mcp-missing-object-authz-check
  return recipe;
}
