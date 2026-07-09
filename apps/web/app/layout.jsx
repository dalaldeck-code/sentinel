import './globals.css';

export const metadata = {
  title: 'Sentinel — repository security scanner',
  description:
    'Scan code for exposed secrets, vulnerable dependencies (OSV.dev), and risky patterns. Secrets & patterns are scanned in your browser — your code never leaves the page.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
