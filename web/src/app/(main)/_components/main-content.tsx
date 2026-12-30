"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { useTranslations } from "next-intl";

import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { cn } from "@/lib/utils";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { UpdateBadge } from "./update-badge";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，
  // 先去掉尾斜杠再判前缀，否则列表页会被误判成详情页而丢掉全局头部。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function WorkspaceSkipLink() {
  const pathname = usePathname();
  if (isFullBleed(pathname)) return null;
  return (
    <a
      href="#workspace-content"
      className="sr-only focus:not-sr-only focus:fixed focus:start-2 focus:top-2 focus:z-[60] focus:rounded-md focus:bg-background focus:p-3 focus:outline-2"
    >
      Skip to workspace
    </a>
  );
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const t = useTranslations("header");
  const [version, setVersion] = useState("");

  useEffect(() => {
    if (auth.isWorkbench()) return;
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  const workbench = auth.isWorkbench();
  const account = workbench ? { ...currentUser, name: "Owner", role: "Offline", avatar: "" } : currentUser;
  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          workbench && "@container/bar h-auto min-h-12 group-has-data-[collapsible=icon]/sidebar-wrapper:h-auto",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div
          className={cn(
            "flex w-full items-center justify-between px-4 lg:px-6",
            workbench && "flex-wrap gap-1 @max-[20rem]/bar:px-1 py-1",
          )}
        >
          <div className="flex items-center gap-1 lg:gap-2">
            <SidebarTrigger className={workbench ? "-ml-1 @max-[20rem]/bar:ml-0" : "-ml-1"} />
            <Separator
              orientation="vertical"
              className={cn(
                "mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center",
                workbench && "@max-[20rem]/bar:hidden",
              )}
            />
            {auth.isDefense() ? (
              <span className={cn("font-medium text-sm", workbench && "@max-[20rem]/bar:sr-only")}>
                {workbench ? "Workbench" : "Offline review"}
              </span>
            ) : (
              <SearchDialog />
            )}
          </div>
          <div className={cn("flex items-center gap-2", workbench && "flex-wrap @max-[20rem]/bar:gap-1")}>
            {!auth.isWorkbench() && version && (
              <span className="hidden font-medium text-muted-foreground text-xs tabular-nums sm:inline">
                {t("version", { version })}
              </span>
            )}
            {!auth.isDefense() && <UpdateBadge />}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[account]} />
          </div>
        </div>
      </header>
      <div
        id="workspace-content"
        data-workbench={workbench || undefined}
        tabIndex={-1}
        className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-3 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0"
      >
        {children}
      </div>
    </>
  );
}
