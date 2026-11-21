import { redirect } from "next/navigation";
import { ShieldCheck } from "lucide-react";
import { getSession } from "@/lib/auth";
import { LoginForm } from "@/components/login-form";

export const metadata = { title: "Sign in" };
export default async function LoginPage() {
  if (await getSession()) redirect("/dashboard");
  return <main id="main-content" className="login-page">
    <section className="login-panel"><div className="login-card">
      <ShieldCheck size={30} color="var(--primary)" aria-hidden="true" />
      <h1>Administrator sign in</h1>
      <LoginForm />
    </div></section>
  </main>;
}
