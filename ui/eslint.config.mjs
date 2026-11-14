import nextCoreWebVitals from "eslint-config-next/core-web-vitals";

const config = [
  ...nextCoreWebVitals,
  {
    rules: {
      // Pages fetch their data in an effect and set state when the request settles.
      // The rule flags the helper's initial loading flag; the pattern is intentional.
      "react-hooks/set-state-in-effect": "off",
    },
  },
  { ignores: [".next/**", "out/**", "node_modules/**", "playwright-report/**", "test-results/**"] },
];

export default config;
