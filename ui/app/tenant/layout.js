"use client";

import { Console } from "../../components/Console";

export default function TenantLayout({ children }) {
  return <Console scope="tenant">{children}</Console>;
}
