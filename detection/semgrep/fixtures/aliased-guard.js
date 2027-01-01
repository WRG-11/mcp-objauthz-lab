// Test fixture for rule: mcp-missing-object-authz-check
//
// The JavaScript twin of aliased-guard.py.
import { requireOwnership as keepOut, checkScope } from "./guards.js";
import * as guards from "./guards.js";

function fixedAlias({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  keepOut(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedModuleCall({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.requireOwnership(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function vulnNameOnly({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  checkScope(caller, "recipes:read");
  // ruleid: mcp-missing-object-authz-check
  return recipe;
}

// Every guard name through its module, plain and awaited.
function fixedModuleRequireOrgAccess({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.requireOrgAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleRequireOrgAccessAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.requireOrgAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleRequireOwnershipAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.requireOwnership(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedModuleRequireAccess({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.requireAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleRequireAccessAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.requireAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedModuleCheckAccess({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.checkAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleCheckAccessAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.checkAccess(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedModuleCheckOwnership({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.checkOwnership(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleCheckOwnershipAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.checkOwnership(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

function fixedModuleAssertOwner({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  guards.assertOwner(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}

async function fixedModuleAssertOwnerAwaited({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  await guards.assertOwner(caller, recipe);
  // ok: mcp-missing-object-authz-check
  return recipe;
}
