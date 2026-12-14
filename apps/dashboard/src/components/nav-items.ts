import { Activity, CloudCog, EyeOff, FileSearch, Gauge, LayoutDashboard, LayoutGrid, ShieldAlert, UserCog, UsersRound } from "lucide-react";

export const NAV_ITEMS = [
  { href: "/dashboard", label: "Visão geral", icon: LayoutDashboard },
  { href: "/dashboard/waf", label: "DurtWall", icon: ShieldAlert },
  { href: "/dashboard/surface", label: "DurtShield", icon: FileSearch },
  { href: "/dashboard/cspm", label: "DurtGuardian", icon: CloudCog },
  { href: "/dashboard/itdr", label: "DurtScope", icon: UserCog },
  { href: "/dashboard/durtmask", label: "DurtMask", icon: EyeOff },
  { href: "/dashboard/security", label: "Security Score", icon: Gauge },
  { href: "/dashboard/logs", label: "Eventos", icon: Activity },
  { href: "/dashboard/services", label: "Serviços", icon: LayoutGrid },
  { href: "/dashboard/account/tenant", label: "Conta", icon: UsersRound },
];

export const ACCOUNT_NAV_ITEMS = [
  { href: "/dashboard/account/tenant", label: "Tenant" },
  { href: "/dashboard/account/users", label: "Usuários" },
  { href: "/dashboard/account/billing", label: "Cobrança" },
];
