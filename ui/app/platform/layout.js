"use client";

import { Console } from "../../components/Console";

export default function PlatformLayout({ children }) {
  return <Console scope="platform">{children}</Console>;
}
