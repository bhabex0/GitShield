import { useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Activity, AlertTriangle, Bot, Brain, ChevronRight, Cpu, Database, Eye, FileCode, FlaskConical, GitBranch, Globe,
  Globe2, HardDrive, KeyRound, LayoutDashboard, Lightbulb, Map, Monitor, Package, RefreshCw, Search, Server, Settings,
  Settings2, Share2, Shield, ShieldAlert, User as UserIcon, Users as UsersIcon, Wrench, Zap,
} from 'lucide-react';
import { roleAtLeast, useAuthStore } from '../store/auth';
import type { UserRole } from '../types';

interface NavItem {
  path: string;
  label: string;
  icon: any;
  minRole?: UserRole;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

// Category-first IA. Every feature remains reachable; entries were regrouped
// and a few labels were normalized for the unified single-domain dashboard.
const navGroups: NavGroup[] = [
  {
    label: 'Monitoring',
    items: [
      { path: '/IRM-dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { path: '/findings', label: 'Findings', icon: AlertTriangle },
      { path: '/dark-web', label: 'Dark Web', icon: Globe2 },
      { path: '/activity', label: 'Activity', icon: Activity },
      { path: '/audit-observability', label: 'Audit & Observability', icon: Eye },
      { path: '/monitor', label: 'Monitor (Legacy)', icon: Monitor },
    ],
  },
  {
    label: 'Operations',
    items: [
      { path: '/scans', label: 'Scans', icon: GitBranch },
      { path: '/repositories', label: 'Repositories', icon: Database },
      { path: '/incidents', label: 'Incidents & SLA', icon: ShieldAlert },
      { path: '/remediation', label: 'Remediation', icon: Wrench },
      { path: '/remediation-page', label: 'Guided Remediation', icon: Wrench },
      { path: '/ai-remediation', label: 'AI Remediation', icon: Bot },
      { path: '/rotation', label: 'Rotation & Offboarding', icon: RefreshCw },
      { path: '/rules', label: 'Rules & Push Protection', icon: FlaskConical },
      { path: '/sprint-ops', label: 'Sprint Scans & Automation', icon: Settings2 },
      { path: '/platform', label: 'Platform & API', icon: Server },
    ],
  },
  {
    label: 'Security & Intelligence',
    items: [
      { path: '/dspm', label: 'DSPM Discovery', icon: Database },
      { path: '/graph', label: 'Security Graph & CIEM', icon: Share2 },
      { path: '/vector', label: 'Vector Search', icon: Search },
      { path: '/ueba', label: 'UEBA Streaming', icon: Activity },
      { path: '/ebpf', label: 'eBPF Sensors', icon: Cpu },
      { path: '/policies', label: 'Policy Authoring', icon: FileCode },
      { path: '/policy', label: 'Policy / GitOps', icon: ShieldAlert },
      { path: '/nhi', label: 'NHI, Evidence & SBOM', icon: KeyRound },
      { path: '/supply-chain', label: 'Supply Chain', icon: Package },
      { path: '/llm-security', label: 'LLM Security', icon: Brain },
      { path: '/attack-paths', label: 'Attack Paths', icon: Map },
      { path: '/aspm', label: 'ASPM', icon: Activity },
      { path: '/enterprise', label: 'Enterprise Suite', icon: Zap },
      { path: '/dast', label: 'DAST', icon: Globe },
      { path: '/ha', label: 'HA / DR', icon: HardDrive },
      { path: '/future-tech', label: 'Future-Tech Security', icon: Lightbulb },
    ],
  },
  {
    label: 'Administration',
    items: [
      { path: '/users', label: 'Users & Teams', icon: UsersIcon },
      { path: '/compliance', label: 'Compliance', icon: Shield },
      { path: '/settings', label: 'Settings', icon: Settings, minRole: 'admin' },
      { path: '/super-admin-dashboard', label: 'Super Admin', icon: LayoutDashboard, minRole: 'admin' },
    ],
  },
];

const settingsSubItems: NavItem[] = [
  { path: '/settings?tab=general', label: 'General', icon: Settings, minRole: 'admin' },
  { path: '/settings?tab=security', label: 'Security', icon: Settings, minRole: 'admin' },
  { path: '/settings?tab=notifications', label: 'Notifications', icon: Settings, minRole: 'admin' },
  { path: '/settings?tab=appearance', label: 'Appearance', icon: Settings, minRole: 'admin' },
  { path: '/settings?tab=advanced', label: 'Advanced', icon: Settings, minRole: 'admin' },
  { path: '/settings?tab=integration', label: 'Integration', icon: Settings, minRole: 'admin' },
];

interface SidebarProps {
  mobileOpen?: boolean;
  onClose?: () => void;
}

export function Sidebar({ mobileOpen = false, onClose }: SidebarProps) {
  const { user } = useAuthStore();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const visibleGroups = navGroups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) => roleAtLeast(user?.role, item.minRole || 'viewer')),
    }))
    .filter((group) => group.items.length > 0);
  const visibleSettings = settingsSubItems.filter((item) => roleAtLeast(user?.role, item.minRole || 'viewer'));

  return (
    <>
      {mobileOpen && (
        <div className="fixed inset-0 bg-black/50 z-30 lg:hidden" onClick={onClose} aria-hidden="true" />
      )}
      <aside
        className={`fixed left-0 top-12 bottom-0 z-30 bg-dark-card border-r border-dark-border transition-all duration-300 flex flex-col ${
          collapsed ? 'w-16' : 'w-64'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
        aria-label="Main navigation"
      >
        <button
          onClick={() => setCollapsed(!collapsed)}
          className="hidden lg:flex absolute -right-3 top-4 w-6 h-6 rounded-full bg-dark-card border border-dark-border items-center justify-center hover:bg-dark-border transition-colors shadow-lg z-10"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          <ChevronRight className={`w-4 h-4 text-dark-muted transition-transform ${collapsed ? 'rotate-180' : ''}`} />
        </button>

        <div className="flex-1 overflow-y-auto p-2">
          {visibleGroups.map((group) => (
            <div key={group.label} className="pt-3 border-t border-dark-border first:border-t-0 first:pt-0">
              {!collapsed && (
                <p className="px-2 pb-1 text-[10px] uppercase tracking-wider text-dark-muted">{group.label}</p>
              )}
              <nav className="space-y-0.5" aria-label={`${group.label} navigation`}>
                {group.items.map((item) => (
                  <NavLink
                    key={item.path}
                    to={item.path}
                    onClick={onClose}
                    className={({ isActive }) =>
                      `sidebar-link ${isActive ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''}`
                    }
                    title={collapsed ? item.label : undefined}
                  >
                    <item.icon className="w-3.5 h-3.5 flex-shrink-0" aria-hidden="true" />
                    {!collapsed && <span>{item.label}</span>}
                  </NavLink>
                ))}
              </nav>

              {group.label === 'Administration' && !collapsed && visibleSettings.length > 0 && (
                <div className="pl-3 pt-2">
                  <p className="px-2 pb-1 text-[10px] uppercase tracking-wider text-dark-muted">Settings</p>
                  <nav className="space-y-0.5" aria-label="Settings categories">
                    {visibleSettings.map((item) => (
                      <NavLink
                        key={item.path}
                        to={item.path}
                        onClick={onClose}
                        className={() =>
                          `sidebar-link !text-[11px] !py-1 ${
                            location.pathname + location.search === item.path ? 'active' : ''
                          }`
                        }
                      >
                        <span>{item.label}</span>
                      </NavLink>
                    ))}
                  </nav>
                </div>
              )}
            </div>
          ))}

          {!collapsed && (
            <div className="pt-4 border-t border-dark-border">
              <div className="px-3 py-2">
                <p className="text-xs text-dark-muted uppercase tracking-wider mb-2">Account</p>
                <div className="flex items-center gap-3 p-2 bg-dark-bg/50 rounded-lg">
                  <div className="w-8 h-8 rounded-full bg-primary-500/20 flex items-center justify-center">
                    <UserIcon className="w-4 h-4 text-primary-400" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-sm font-medium text-dark-text truncate">
                      {user?.full_name || user?.name || user?.username || 'User'}
                    </p>
                    <p className="text-xs text-dark-muted truncate">{user?.role || 'viewer'}</p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}

export default Sidebar;
