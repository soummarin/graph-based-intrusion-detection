import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { get, raw, send, session } from "../lib/api";
import { Input, Loading, Problem } from "../components/ui";

export default function Login() {
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => get<{ needs_setup: boolean }>("/auth/setup") });
  const [email, setEmail] = useState(""), [password, setPassword] = useState(""), [error, setError] = useState<unknown>(null), [busy, setBusy] = useState(false);
  const first = setup.data?.needs_setup;
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const t = first ? await send<{ access_token: string }>("POST", "/auth/setup", { email, password })
        : await (await raw("/auth/login", { method: "POST", body: new URLSearchParams({ username: email, password }) })).json();
      session.set(t.access_token);
    } catch (err) { setError(err); } finally { setBusy(false); }
  }
  return (
    <main className="grid min-h-dvh place-items-center px-5">
      <form onSubmit={submit} className="grid w-full max-w-[360px] gap-4">
        <div><h1>GraphGuard AI</h1><p className="mt-1 text-muted">{first ? "Create the administrator account for this installation." : "Sign in to analyse network flows."}</p></div>
        {setup.isPending ? <Loading what="sign-in" /> : setup.isError ? <Problem error={setup.error} /> : <>
          <Input label="Email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <Input label={first ? "Password, at least 10 characters" : "Password"} type="password" autoComplete={first ? "new-password" : "current-password"} minLength={first ? 10 : 1} required value={password} onChange={(e) => setPassword(e.target.value)} />
          {error != null && <Problem error={error} />}
          <button className="btn btn-main" disabled={busy}>{first ? "Create account" : "Sign in"}</button></>}
      </form>
    </main>
  );
}
