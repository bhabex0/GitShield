import { useState } from 'react';
import { Link, useLocation, NavLink } from 'react-router-dom';
import { ChevronRight, ChevronDown, LayoutDashboard, GitBranch, AlertTriangle, GitCommit, Database, Settings, Users, Shield, Package, Brain, Map, Activity, Box, HardDrive, ShieldAlert, Wrench, Zap, Globe, Terminal, Layers } from 'lucide-react';
import { useAuthStore } from '../store/auth';

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { path: '/findings', label: 'Findings', icon: AlertTriangle, badge: 3 },
  { path: '/scans', label: 'Scans', icon: GitCommit },
  { path: '/repositories', label: 'Repositories', icon: Database },
  { path: '/users', label: 'Users & Teams', icon: Users },
  { path: '/settings', label: 'Settings', icon: Settings },
];

const enterpriseItems = [
  { path: '/compliance', label: 'Compliance', icon: Shield },
  { path: '/supply-chain', label: 'Supply Chain', icon: Package },
  { path: '/llm-security', label: 'LLM Security', icon: Brain },
  { path: '/attack-paths', label: 'Attack Paths', icon: Map },
  { path: '/aspm', label: 'ASPM', icon: Activity },
  { path: '/remediation', label: 'Remediation', icon: Wrench },
  { path: '/enterprise', label: 'Enterprise Scan', icon: Zap },
  { path: '/ha', label: 'HA/DR', icon: HardDrive },
  { path: '/dast', label: 'DAST', icon: Globe },
  { path: '/policy', label: 'Policy Engine', icon: ShieldAlert },
  { path: '/remediation-page', label: 'AI Remediation', icon: Wrench },
];

export function Sidebar() {
  const { user } = useAuthStore();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const [enterpriseOpen, setEnterpriseOpen] = useState(false);

  const isActive = (path: string) => location.pathname === path;
  const isEnterpriseActive = enterpriseItems.some(item => location.pathname === item.path);

  return (
    <aside
      className={`fixed left-0 top-16 bottom-0 z-30 bg-dark-card border-r border-dark-border transition-all duration-300 flex flex-col ${collapsed ? 'w-16' : 'w-64'}`}
      aria-label="Main navigation"
    >
      {/* Toggle button */}
      <button
        onClick={() => setCollapsed(!collapsed)}
        className="absolute -right-3 top-4 w-6 h-6 rounded-full bg-dark-card border border-dark-border flex items-center justify-center hover:bg-dark-border transition-colors shadow-lg z-10"
        aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
      >
        <ChevronRight className={`w-4 h-4 text-dark-muted transition-transform ${collapsed ? 'rotate-180' : ''}`} />
      </button>

      <div className="flex-1 overflow-y-auto p-3 space-y-1">
        {/* Main Navigation */}
        <nav className="space-y-1" aria-label="Main navigation">
          {navItems.map((item) => {
            const active = isActive(item.path);
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={`sidebar-link ${active ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''}`}
                aria-current={active ? 'page' : undefined}
                title={collapsed ? item.label : undefined}
              >
                <item.icon className="w-5 h-5 flex-shrink-0" aria-hidden="true" />
                {!collapsed && (
                  <>
                    <span>{item.label}</span>
                    {item.badge && (
                      <span className="ml-auto badge badge-critical">{item.badge}</span>
                    )}
                  </>
                }
              </NavLink>
            );
          })}

          {/* Enterprise section */}
          <div className="pt-4 border-t border-dark-border">
            <button
              onClick={() => setEnterpriseOpen(!enterpriseOpen)}
              className={`sidebar-link ${isEnterpriseActive ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''} w-full`}
              aria-expanded={enterpriseOpen}
              aria-controls="enterprise-menu"
            >
                <Zap className="w-5 h-5 flex-shrink-0" aria-hidden="true" />
                {!collapsed && (
                  <>
                    <span>Enterprise</span>
                    <ChevronRight className={`ml-auto w-4 h-4 transition-transform ${enterpriseOpen ? 'rotate-90' : ''}`} />
                  </>
                }
            </button>

            <div
              id="enterprise-menu"
              className={`overflow-hidden transition-all duration-200 ${collapsed ? 'hidden' : enterpriseOpen ? 'max-h-96 opacity-100' : 'max-h-0 opacity-0'}`}
            >
              <nav className="space-y-1 pt-2 pl-2" aria-label="Enterprise features">
                {enterpriseItems.map((item) => {
                  const active = isActive(item.path);
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      className={`sidebar-link ${active ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''} text-xs`}
                      aria-current={active ? 'page' : undefined}
                      title={collapsed ? item.label : undefined}
                    >
                      <item.icon className="w-4 h-4 flex-shrink-0" aria-hidden="true" />
                      {!collapsed && <span>{item.label}</span>}
                    </NavLink>
                  );
                })}
              </nav>
            </div>
          </div>
        </nav>

        {/* User info at bottom */}
        {!collapsed && (
          <div className="pt-4 border-t border-dark-border">
            <div className="px-3 py-2">
              <p className="text-xs text-dark-muted uppercase tracking-wider mb-2">Account</p>
              <div className="flex items-center gap-3 p-2 bg-dark-bg/50 rounded-lg">
                <div className="w-8 h-8 rounded-full bg-primary-500/20 flex items-center justify-center">
                  <User className="w-4 h-4 text-primary-400" />
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-dark-text truncate">
                    {useAuthStore.getState().user?.full_name || useAuthStore.getState().user?.username}
                  </p>
                  <p className="text-xs text-dark-muted truncate">{useAuthStore.getState().user?.role}</p>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
}