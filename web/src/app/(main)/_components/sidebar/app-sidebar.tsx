"use client";

import { Suspense, useEffect, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { Activity, FileText, FolderKanban, History, House, Library, Settings, ShieldCheck, Undo2 } from "lucide-react";
import { useTranslations } from "next-intl";
import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { caseIdentifier } from "@/features/cases/client";
import { path } from "@/features/cases/common";
import { useCurrentUser } from "@/hooks/use-current-user";
import { auth } from "@/lib/auth";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

function DefenseNavigation() {
  const { isMobile, setOpenMobile } = useSidebar();
  useEffect(() => {
    const close = () => setOpenMobile(false);
    window.addEventListener("omniforge:close-navigation", close);
    return () => window.removeEventListener("omniforge:close-navigation", close);
  }, [setOpenMobile]);
  const [blocked, setBlocked] = useState("");
  const params = useSearchParams();
  const historical = params.get("source") === "historical";
  const selected =
    !historical && params.get("source") === "core" && params.getAll("id").length === 1
      ? caseIdentifier.safeParse(params.get("id")).data
      : undefined;
  const view = params.get("view");
  const detection = !historical && view === "detection";
  const home = auth.isWorkbench() && !params.has("source") && !params.has("id") && !detection;
  const offline = auth.isWorkbench();
  const links = [
    ...(offline ? [{ title: "Home", icon: House, href: "/cases/", active: home && !view }] : []),
    {
      title: "Cases",
      icon: FolderKanban,
      href: path(false),
      active:
        !historical &&
        !detection &&
        !home &&
        !["review", "report", "findings"].includes(view ?? "") &&
        !(offline && selected && !view),
    },
    ...(offline
      ? [
          ...(selected
            ? [
                { title: "Evidence and notes", icon: Library, href: path(false, selected), active: !view },
                {
                  title: "Case findings",
                  icon: FileText,
                  href: path(false, selected) + "&view=findings",
                  active: view === "findings",
                },
              ]
            : []),
          { title: "Review", icon: Library, href: path(false, selected) + "&view=review", active: view === "review" },
        ]
      : []),
    { title: "Detection", icon: ShieldCheck, href: path(false, selected) + "&view=detection", active: detection },
    ...(offline
      ? [
          {
            title: "Review report and package",
            icon: FileText,
            href: path(false, selected) + "&view=report",
            active: view === "report",
          },
          { title: "Activity", icon: Activity, href: "/cases/?view=activity", active: home && view === "activity" },
          { title: "Settings", icon: Settings, href: "/cases/?view=settings", active: home && view === "settings" },
          {
            title: "Release and recovery",
            icon: Undo2,
            href: "/cases/?view=release",
            active: home && view === "release",
          },
        ]
      : []),
    { title: "Historical cases", icon: History, href: path(true), active: historical },
  ];
  return (
    <SidebarGroup role="navigation" aria-label="Workspace">
      {blocked && (
        <p role="alert" className="p-2 text-sm">
          {blocked}
        </p>
      )}
      <SidebarMenu>
        {links.map(({ title, icon: Icon, href, active }) => (
          <SidebarMenuItem key={title}>
            <SidebarMenuButton
              asChild
              className="h-auto min-h-9 py-2 [&>span:last-child]:whitespace-normal [&>span:last-child]:text-clip"
              isActive={active}
              tooltip={title}
            >
              <Link
                href={href}
                data-case-section={
                  offline &&
                  selected &&
                  [
                    "Evidence and notes",
                    "Case findings",
                    "Review",
                    "Detection",
                    "Review report and package",
                    "Release and recovery",
                  ].includes(title)
                    ? true
                    : undefined
                }
                prefetch={false}
                aria-current={active ? "page" : undefined}
                onClick={(event) => {
                  if (!offline || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
                  setBlocked("");
                  if (!event.currentTarget.hasAttribute("data-case-section")) {
                    if (isMobile) setOpenMobile(false);
                    return;
                  }
                  event.preventDefault();
                  if (
                    !document.querySelector("[data-case-dirty]") ||
                    document.querySelector("[hidden] [data-case-dirty]")
                  ) {
                    setBlocked("Wait for the current case to open or recheck access.");
                    return;
                  }
                  const activate = () =>
                    window.dispatchEvent(
                      title === "Release and recovery"
                        ? new Event("omniforge:recovery-status")
                        : new CustomEvent("omniforge:case-section", {
                            detail: new URL(href, location.href).searchParams.get("view") ?? "notes",
                          }),
                    );
                  if (!isMobile) {
                    activate();
                    return;
                  }
                  setOpenMobile(false);
                  // Radix retains its modal focus trap through the closing animation.
                  const sheet = event.currentTarget.closest('[role="dialog"]');
                  if (!sheet) {
                    requestAnimationFrame(activate);
                    return;
                  }
                  const observer = new MutationObserver(() => {
                    if (sheet.isConnected) return;
                    observer.disconnect();
                    if (location.search === "?" + params.toString()) activate();
                  });
                  observer.observe(document.body, { childList: true, subtree: true });
                  window.setTimeout(() => observer.disconnect(), 1500);
                }}
              >
                <Icon aria-hidden />
                <span>{title}</span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        ))}
      </SidebarMenu>
    </SidebarGroup>
  );
}

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const { setOpenMobile } = useSidebar();
  const currentUser = useCurrentUser();
  const t = useTranslations("Aegis");
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;
  const landing = auth.isDefense() ? path(false) : "/dashboard";

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild className="h-auto">
              <Link
                prefetch={false}
                href={auth.isWorkbench() ? "/cases/" : landing}
                onNavigate={() => setOpenMobile(false)}
              >
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src="/omniforge.svg" alt="" width={40} height={40} className="shrink-0" />
                <span className="flex flex-col">
                  <span className="font-semibold text-base">{APP_CONFIG.name}</span>
                  <span className="text-muted-foreground text-xs">
                    {auth.isWorkbench() ? "Personal 6 · Offline" : t("attribution")}
                  </span>
                </span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        {auth.isDefense() ? (
          <Suspense fallback={null}>
            <DefenseNavigation />
          </Suspense>
        ) : (
          <NavMain items={sidebarItems} />
        )}
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter>
        <NavUser
          user={auth.isDefense() ? { ...currentUser, name: "Owner", email: "Offline", avatar: "" } : currentUser}
        />
      </SidebarFooter>
    </Sidebar>
  );
}
