import "./globals.css";

export const metadata = {
  title: "govagent-platform",
  description: "Enterprise governance console for tenants, policy, and audit.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
