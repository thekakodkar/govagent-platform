export const GLOBAL_FLOOR_TEMPLATE = {
  metadata: { agent_name: "GlobalFloor" },
  fiscal_governance: {
    global_limits: {
      daily_budget_usd: 1000,
      recursive_tco_limit: 1000,
    },
  },
  alignment: {
    mission: "Keep tenant spend inside the published floor.",
  },
};

export const TENANT_POLICY_TEMPLATE = {
  metadata: { agent_name: "TenantPolicy" },
  fiscal_governance: {
    global_limits: {
      daily_budget_usd: 100,
      recursive_tco_limit: 500,
    },
  },
  infrastructure: {
    routing_mode: "LOCAL_ONLY",
    default_provider: "scripted",
  },
  alignment: {
    mission: "Operate inside the active global floor.",
  },
};

export function pretty(value) {
  return JSON.stringify(value, null, 2);
}
