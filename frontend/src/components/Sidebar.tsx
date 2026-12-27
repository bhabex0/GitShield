import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, NavLink } from 'react-router-dom';
import { ChevronRight, ChevronDown, LayoutDashboard, GitBranch, AlertTriangle, GitCommit, Database, Settings, Users, Shield, Package, Brain, Map, Activity, Box, HardDrive, ShieldAlert, Wrench, Zap, Globe, Terminal, Layers } from 'lucide-react';
import { useAuthStore } from '../store/auth';

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, feature: 'dashboard.view' },
  { path: '/findings', label: 'Findings', icon: AlertTriangle, badge: 3, feature: 'findings.view' },
  { path: '/scans', label: 'Scans', icon: GitCommit, feature: 'scans.view' },
  { path: '/repositories', label: 'Repositories', icon: Database, feature: 'repositories.view' },
  { path: '/users', label: 'Users & Teams', icon: Users, feature: 'users.view' },
  { path: '/settings', label: 'Settings', icon: Settings, feature: 'settings.view' },
];

const enterpriseItems = [
  { path: '/compliance', label: 'Compliance', icon: Shield, feature: 'compliance.view' },
  { path: '/supply-chain', label: 'Supply Chain', icon: Package, feature: 'supplychain.view' },
  { path: '/llm-security', label: 'LLM Security', icon: Brain, feature: 'llmsecurity.view' },
  { path: '/attack-paths', label: 'Attack Paths', icon: Map, feature: 'attackpaths.view' },
  { path: '/aspm', label: 'ASPM', icon: Activity, feature: 'aspm.view' },
  { path: '/remediation', label: 'Remediation', icon: Wrench, feature: 'remediation.view' },
  { path: '/enterprise', label: 'Enterprise Scan', icon: Zap, feature: 'enterprise.view' },
  { path: '/ha', label: 'HA/DR', icon: HardDrive, feature: 'ha.view' },
  { path: '/dast', label: 'DAST', icon: Globe, feature: 'dast.view' },
  { path: '/policy', label: 'Policy Engine', icon: ShieldAlert, feature: 'policy.view' },
  { path: '/remediation-page', label: 'AI Remediation', icon: Wrench, feature: 'remediation.view' },
];

export function Sidebar() {
  const { user } = useAuthStore();
  const location = useLocation();
  // Below the lg breakpoint the content is only offset by the narrow rail
  // (Layout uses ml-16), so the rail has to be collapsed or it would cover
  // the page.  Above it the full sidebar and the ml-64 offset match.
  const isNarrow = () => typeof window !== 'undefined' && window.innerWidth < 1024;
  const [collapsed, setCollapsed] = useState(isNarrow);
  const [enterpriseOpen, setEnterpriseOpen] = useState(false);
  const narrowRef = useRef(isNarrow());

  // Follow the breakpoint: collapse when the window gets narrow, expand again
  // when there is room.  A manual toggle still works in between.
  useEffect(() => {
    const onResize = () => {
      const narrow = isNarrow();
      if (narrow !== narrowRef.current) {
        narrowRef.current = narrow;
        setCollapsed(narrow);
      }
    };
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Feature grants decided in the Super Admin control plane. The API stays
  // fail-closed; this only hides what the account is not allowed to use.
  const features = user?.features || {};
  const allowed = (feature?: string) => !feature || features[feature] !== false;
  const visibleNavItems = navItems.filter((item) => allowed(item.feature));
  const visibleEnterpriseItems = enterpriseItems.filter((item) => allowed(item.feature));

  const isActive = (path: string) => location.pathname === path;
  const isEnterpriseActive = visibleEnterpriseItems.some(item => location.pathname === item.path);

  return (
    <aside
      className={`fixed left-0 top-12 bottom-0 z-30 bg-dark-card border-r border-dark-border transition-all 
duration-300 flex flex-col ${collapsed ? 'w-16' : 'w-64'}`}
      aria-label="Main navigation"
    >
      {/* Toggle button */}
      <button
        onClick={() => setCollapsed(!collapsed)}
        className="absolute -right-3 top-4 w-6 h-6 rounded-full bg-dark-card border border-dark-border flex 
items-center justify-center hover:bg-dark-border transition-colors shadow-lg z-10"
        aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
      >
        <ChevronRight className={`w-4 h-4 text-dark-muted transition-transform ${collapsed ? 'rotate-180' : ''}`} />
      </button>

      <div className="flex-1 overflow-y-auto p-3 space-y-1">
        {/* Main Navigation */}
        <nav className="space-y-1" aria-label="Main navigation">
          {visibleNavItems.map((item) => {
            const active = isActive(item.path);
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={`sidebar-link ${active ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''}`}
                aria-current={active ? 'page' : undefined}
                aria-label={collapsed ? item.label : undefined}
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
                )}
              </NavLink>
            );
          })}

          {/* Enterprise section */}
          <div className="pt-4 border-t border-dark-border">
            <button
              onClick={() => setEnterpriseOpen(!enterpriseOpen)}
              className={`sidebar-link ${isEnterpriseActive ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''} 
w-full`}
              aria-expanded={enterpriseOpen}
              aria-controls="enterprise-menu"
              aria-label="Enterprise features"
              title={collapsed ? 'Enterprise' : undefined}
            >
                <Zap className="w-5 h-5 flex-shrink-0" aria-hidden="true" />
                {!collapsed && (
                  <>
                    <span>Enterprise</span>
                    <ChevronRight className={`ml-auto w-4 h-4 transition-transform ${enterpriseOpen ? 'rotate-90' : 
''}`} />
                  </>
                )}
            </button>

            <div
              id="enterprise-menu"
              className={`overflow-hidden transition-all duration-200 ${collapsed ? 'hidden' : enterpriseOpen ? 
'max-h-96 opacity-100' : 'max-h-0 opacity-0'}`}
            >
              <nav className="space-y-1 pt-2 pl-2" aria-label="Enterprise features">
                {visibleEnterpriseItems.map((item) => {
                  const active = isActive(item.path);
                  return (
                    <NavLink
                      key={item.path}
                      to={item.path}
                      className={`sidebar-link ${active ? 'active' : ''} ${collapsed ? 'justify-center px-2' : ''} 
text-xs`}
                      aria-current={active ? 'page' : undefined}
                      aria-label={collapsed ? item.label : undefined}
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
      </div>
    </aside>
  );
}