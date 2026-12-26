"use client";

import { Suspense } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { FolderKanban, History, House, ShieldCheck } from "lucide-react";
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
  const params = useSearchParams();
  const historical = params.get("source") === "historical";
  const selected =
    !historical && params.get("source") === "core" && params.getAll("id").length === 1
      ? caseIdentifier.safeParse(params.get("id")).data
      : undefined;
  const detection = !historical && params.get("view") === "detection";
  const home = auth.isWorkbench() && !params.has("source") && !params.has("id") && !detection;
  const links = [
    ...(auth.isWorkbench() ? [{ title: "Home", icon: House, href: "/cases/", active: home }] : []),
    { title: "Cases", icon: FolderKanban, href: path(false), active: !historical && !detection && !home },
    { title: "Detection", icon: ShieldCheck, href: path(false, selected) + "&view=detection", active: detection },
    { title: "Historical cases", icon: History, href: path(true), active: historical },
  ];
  return (
    <SidebarGroup>
      <SidebarMenu>
        {links.map(({ title, icon: Icon, href, active }) => (
          <SidebarMenuItem key={title}>
            <SidebarMenuButton asChild isActive={active} tooltip={title}>
              <Link href={href} prefetch={false} aria-current={active ? "page" : undefined}>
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
            <SidebarMenuButton asChild>
              <Link prefetch={false} href={auth.isWorkbench() ? "/cases/" : landing}>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src="/omniforge.svg" alt="OmniForge" width={40} height={40} className="shrink-0" />
                <span className="flex flex-col">
                  <span className="font-semibold text-base">{APP_CONFIG.name}</span>
                  <span className="text-[10px] text-muted-foreground">{t("attribution")}</span>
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
        <NavUser user={auth.isDefense() ? { ...currentUser, name: "Owner" } : currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
