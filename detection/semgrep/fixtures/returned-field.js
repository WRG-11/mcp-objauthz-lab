// Test fixture for rule: mcp-missing-object-authz-check
//
// The JavaScript twin of returned-field.py.

async function vulnField({ recipeId }) {
  const caller = await resolveCaller();
  const recipe = await kitchen.getRecipe(recipeId);
  // ruleid: mcp-missing-object-authz-check
  return recipe.steps;
}

function vulnAnswerDropped({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  canRead(caller, recipe);
  // ruleid: mcp-missing-object-authz-check
  return recipe.steps;
}

function vulnAnswerLogged({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (!canRead(caller, recipe)) {
    log.warn("recipe read from another team");
  }
  // ruleid: mcp-missing-object-authz-check
  return recipe.steps;
}

function fixedAnswerUsed({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  if (!canRead(caller, recipe)) {
    throw new Error("not yours");
  }
  // ok: mcp-missing-object-authz-check
  return recipe.steps;
}

function okStateField({ recipeId }) {
  const caller = resolveCaller();
  const recipe = kitchen.getRecipe(recipeId);
  // ok: mcp-missing-object-authz-check
  return recipe.status;
}
