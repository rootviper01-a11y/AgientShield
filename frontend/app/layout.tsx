import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    template: "%s | AgentShield",
    default: "AgentShield — AI Agent Permission Firewall",
  },
  description:
    "Autonomous AI Agent Permission Firewall — intercept, evaluate, and enforce tool call policies",
  robots: "noindex, nofollow", // Internal tool — do not index
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </head>
      <body className="min-h-screen bg-gray-50 font-sans antialiased">{children}</body>
    </html>
  );
}
