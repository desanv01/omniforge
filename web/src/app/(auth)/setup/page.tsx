"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

export default function SetupPage() {
  const router = useRouter();
  const t = useTranslations("auth");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [paired, setPaired] = useState(false);
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    auth
      .status()
      .then(({ initialized, integrated }) => {
        setPaired(integrated);
        if (initialized) router.replace("/login");
      })
      .catch(() => setError(t("setup.errorBackend")))
      .finally(() => setChecking(false));
  }, [router, t]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) {
      setError(t("setup.errorMismatch"));
      return;
    }
    if (password.length < 8) {
      setError(t("setup.errorTooShort"));
      return;
    }
    setLoading(true);
    setError("");
    try {
      window.location.replace(auth.accept(await api.initPassword(password, paired ? code.trim() : undefined)));
    } catch (err) {
      setError(err instanceof Error ? err.message : t("setup.errorInit"));
    } finally {
      setLoading(false);
    }
  }

  if (checking) return null;

  return (
    <div className="flex h-dvh">
      {/* Left panel */}
      <div className="hidden flex-col items-center justify-center bg-primary p-12 text-center lg:flex lg:w-1/3">
        <div className="relative flex items-center justify-center">
          <div className="absolute size-80 rounded-full border border-primary-foreground/10" />
          <div className="absolute size-60 rounded-full border border-primary-foreground/15" />
          <div className="absolute size-40 rounded-full border border-primary-foreground/20" />
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/omniforge.svg" alt="OmniForge" width={160} height={160} className="relative brightness-0 invert" />
        </div>
      </div>

      {/* Right panel */}
      <div className="flex w-full items-center justify-center bg-background p-8 lg:w-2/3">
        <div className="w-full max-w-md space-y-10 py-24 lg:py-32">
          <div className="space-y-4 text-center">
            <h2 className="text-2xl font-medium tracking-tight">{t("setup.title")}</h2>
            <p className="mx-auto max-w-xl text-muted-foreground">{t("setup.desc")}</p>
          </div>
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            {paired && (
              <div className="space-y-1.5">
                <Label htmlFor="setup-code">Owner setup code</Label>
                <Input id="setup-code" type="password" required autoComplete="one-time-code"
                  value={code} onChange={(e) => setCode(e.target.value)} aria-describedby="setup-help" />
                <p id="setup-help" className="text-muted-foreground text-sm">
                  Open setup-code.txt in your private OmniForge profile. This code is needed only at first setup.
                </p>
              </div>
            )}
            <div className="space-y-1.5">
              <Label htmlFor="password">{t("setup.newPassword")}</Label>
              <Input
                id="password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t("setup.newPasswordPlaceholder")}
                autoFocus
                autoComplete="new-password"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="confirm">{t("setup.confirmPassword")}</Label>
              <Input
                id="confirm"
                type="password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder={t("setup.confirmPlaceholder")}
                autoComplete="new-password"
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <Button type="submit" className="w-full" disabled={loading || !password || !confirm}>
              {loading ? t("setup.submitting") : t("setup.submit")}
            </Button>
          </form>
        </div>
      </div>
    </div>
  );
}
