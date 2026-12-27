import { Outlet, NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useState, useEffect } from 'react';
import {
  LayoutDashboard,
  Activity,
  AlertTriangle,
  Shield,
  Settings,
  Menu,
  X,
  Bell,
  ShieldCheck,
  ChevronLeft,
  ChevronRight,
  WifiOff,
  AlertCircle,
  HelpCircle,
} from 'lucide-react';
import { useWebSocket } from '@/context/WebSocketContext';

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, shortcut: '1' },
  { path: '/events', label: 'Events', icon: Activity, shortcut: '2' },
  { path: '/alerts', label: 'Alerts', icon: AlertTriangle, shortcut: '3' },
  { path: '/rules', label: 'Rules', icon: Shield, shortcut: '4' },
  { path: '/settings', label: 'Settings', icon: Settings, shortcut: '5' },
] as const;

export function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  const { connected, latestAlert, reconnect } = useWebSocket();
  const [showHelp, setShowHelp] = useState(false);

  const handleNavClick = (path: string) => {
    navigate(path);
    if (window.innerWidth < 1024) setSidebarOpen(false);
  };

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.metaKey || e.ctrlKey) {
      const num = parseInt(e.key);
      if (num >= 1 && num <= navItems.length) {
        e.preventDefault();
        handleNavClick(navItems[num - 1].path);
      }
      if (e.key === 'k') {
        e.preventDefault();
        setShowHelp(true);
      }
    }
    if (e.key === 'Escape') {
      setSidebarOpen(false);
      setShowHelp(false);
    }
  };

  useEffect(() => {
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  const toggleSidebarCollapse = () => {
    setSidebarCollapsed(!sidebarCollapsed);
    if (window.innerWidth < 1024) setSidebarOpen(false);
  };

  return (
    <>
      <a href="#main-content" className="skip-link">Skip to main content</a>
      <div id="live-region" className="live-region" aria-live="polite" aria-atomic="true" />
      <div className="layout">
        <aside
          className={`sidebar ${sidebarOpen ? 'open' : ''} ${sidebarCollapsed ? 'collapsed' : ''}`}
          aria-label="Main navigation"
        >
          <div className="flex items-center justify-between p-4 border-b border-border">
            <div className="flex items-center gap-3">
              <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-accent to-accent-secondary flex items-center justify-center">
                <ShieldCheck className="w-5 h-5 text-bg-primary" />
              </div>
              {!sidebarCollapsed && (
                <span className="font-semibold text-lg bg-gradient-to-r from-fg-primary to-accent bg-clip-text text-transparent">
                  git-shield
                </span>
              )}
            </div>
            <button
              className="btn-ghost btn-sm md:hidden"
              onClick={() => setSidebarOpen(false)}
              aria-label="Close sidebar"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="flex-1 p-4 space-y-1" role="navigation" aria-label="Main navigation">
            {navItems.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={() => handleNavClick(item.path)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-accent-dim text-accent-text shadow-glow'
                      : 'text-fg-tertiary hover:bg-bg-tertiary hover:text-fg-primary'
                  }`
                }
                aria-current={location.pathname === item.path ? 'page' : undefined}
                aria-label={item.label}
                title={sidebarCollapsed ? item.label : undefined}
              >
                <item.icon className="w-5 h-5 flex-shrink-0" aria-hidden="true" />
                {!sidebarCollapsed && <span>{item.label}</span>}
                {!sidebarCollapsed && (
                  <kbd className="ml-auto px-1.5 py-0.5 text-xs font-mono bg-bg-tertiary rounded text-fg-muted">
                    {item.shortcut}
                  </kbd>
                )}
              </NavLink>
            ))}
          </nav>

          <div className="p-4 border-t border-border">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <span className={`w-2 h-2 rounded-full animate-pulse ${connected ? 'bg-success' : 'bg-danger'}`} aria-hidden="true" />
                {!sidebarCollapsed && (
                  <span className="text-fg-tertiary text-xs">
                    {connected ? 'Connected' : 'Disconnected'}
                  </span>
                )}
              </div>
              <button
                className="btn-ghost btn-sm"
                onClick={toggleSidebarCollapse}
                aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              >
                {sidebarCollapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </aside>

        <div className="main">
          <header className="header">
            <div className="flex items-center gap-4">
              <button
                className="btn-ghost btn-sm md:hidden"
                onClick={() => setSidebarOpen(true)}
                aria-label="Open menu"
              >
                <Menu className="w-5 h-5" />
              </button>
              {!sidebarCollapsed && (
                <h1 className="font-semibold text-lg hidden sm:block">
                  {navItems.find((i) => location.pathname === i.path || location.pathname.startsWith(i.path + '/'))?.label || 'Dashboard'}
                </h1>
              )}
            </div>

            <div className="flex items-center gap-3">
              <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-bg-tertiary text-xs text-fg-tertiary">
                <span className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-medium ${connected ? 'text-success bg-success/10' : 'text-danger-text bg-danger/10'}`}>
                  <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
                  {connected ? 'Live' : 'Offline'}
                </span>
                {!connected && (
                  <button
                    className="btn-ghost btn-xs ml-1"
                    onClick={reconnect}
                    aria-label="Reconnect"
                  >
                    <WifiOff className="w-3 h-3" />
                  </button>
                )}
              </div>

              <button
                className="relative btn-ghost"
                onClick={() => { if (latestAlert) window.location.href = `/alerts/${latestAlert.id}`; }}
                disabled={!latestAlert}
                aria-label={latestAlert ? `View latest alert: ${latestAlert.rule_detail}` : 'No alerts'}
              >
                <Bell className="w-5 h-5 text-warning" />
                {latestAlert && (
                  <span className="absolute -top-1 -right-1 w-5 h-5 bg-danger-solid text-xs rounded-full flex items-center justify-center">
                    1
                  </span>
                )}
              </button>

              <button
                className="btn-ghost btn-sm hidden sm:flex"
                onClick={() => setShowHelp(true)}
                aria-label="Keyboard shortcuts"
              >
                <HelpCircle className="w-4 h-4" />
              </button>

              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-accent to-accent-secondary flex items-center justify-center">
                <span className="text-xs font-bold text-bg-primary">GS</span>
              </div>
            </div>
          </header>

          <main id="main-content" className="content">
            <Outlet />
          </main>
        </div>
      </div>

      {showHelp && (
        <div className="modal-overlay" onClick={() => setShowHelp(false)} role="dialog" aria-modal="true" aria-labelledby="help-title">
          <div className="modal max-w-md" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 id="help-title" className="modal-title">Keyboard Shortcuts</h2>
              <button className="modal-close" onClick={() => setShowHelp(false)} aria-label="Close">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="modal-body space-y-3">
              <div className="grid grid-cols-2 gap-2 text-sm">
                <kbd className="px-2 py-1 bg-bg-tertiary rounded font-mono text-xs">⌘/Ctrl + 1-5</kbd>
                <span className="text-fg-tertiary">Navigate sections</span>
                <kbd className="px-2 py-1 bg-bg-tertiary rounded font-mono text-xs">⌘/Ctrl + K</kbd>
                <span className="text-fg-tertiary">Open help</span>
                <kbd className="px-2 py-1 bg-bg-tertiary rounded font-mono text-xs">Esc</kbd>
                <span className="text-fg-tertiary">Close dialogs/sidebar</span>
                <kbd className="px-2 py-1 bg-bg-tertiary rounded font-mono text-xs">Tab</kbd>
                <span className="text-fg-tertiary">Navigate tables</span>
              </div>
            </div>
            <div className="modal-footer">
              <button className="btn-secondary" onClick={() => setShowHelp(false)}>Got it</button>
            </div>
          </div>
        </div>
      )}

      {latestAlert && !showHelp && (
        <div className="fixed bottom-6 right-6 z-50 animate-slideInRight" role="alert">
          <div className="card p-4 max-w-sm shadow-xl border-l-4 border-warning">
            <div className="flex items-start gap-3">
              <AlertCircle className="w-5 h-5 text-warning flex-shrink-0" />
              <div className="flex-1 min-w-0">
                <p className="font-medium text-sm">New Alert</p>
                <p className="text-xs text-fg-tertiary mt-1 truncate">{latestAlert.rule_detail}</p>
              </div>
              <button
                className="btn-ghost btn-sm text-warning"
                onClick={() => window.location.href = `/alerts/${latestAlert.id}`}
              >
                View
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}