import type { Metadata } from "next";
import Link from "next/link";
import { Shield, Plus } from "lucide-react";
import "./globals.css";

export const metadata: Metadata = {
  title: "IronGuard Ai — منصة الفحص الأمني وطبقات الحماية",
  description: "فحص أمني موحّد للتطبيقات والمشاريع البرمجية مع تقارير عربية وطبقات حماية ذكية.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="ar" dir="rtl">
      <body>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand">
              <span className="brand-icon">
                <Shield size={19} />
              </span>
              <span>IronGuard Ai</span>
            </Link>
            <nav className="nav-links">
              <Link href="/" className="btn btn-sm">
                لوحة التحكم
              </Link>
              <Link href="/projects/import" className="btn btn-sm">
                ??????? ZIP / GitHub
              </Link>
              <Link href="/projects/new" className="btn btn-primary btn-sm">
                <Plus size={15} />
                مشروع جديد
              </Link>
            </nav>
          </div>
        </header>
        <main className="container">{children}</main>
      </body>
    </html>
  );
}