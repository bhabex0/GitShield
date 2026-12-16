import { Outlet, NavLink, useNavigate, useLocation } from 'react-router-dom';
import { useState } from 'react';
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
} from 'lucide-react';
import { useWebSocket } from '@/context/WebSocketContext';

const navItems = [
  { path: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { path: '/events', label: 'Events', icon: Activity },
  { path: '/alerts', label: 'Alerts', icon: AlertTriangle },
  { path: '/rules', label: 'Rules', icon: Shield },
  { path: '/settings', label: 'Settings', icon: Settings },
];

export function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();
  const { connected, latestAlert } = useWebSocket();

  const handleNavClick = (path: string) => {
    navigate(path);
    if (window.innerWidth < 1024) setSidebarOpen(false);
  };

  return (
    <div className="layout">
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`} aria-label="Main navigation">
        <div className="flex items-center justify-between p-4 border-b border-border">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-accent-dim flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-accent" />
            </div>
            <span className="font-semibold text-lg">git-shield</span>
          </div>
          <button
            className="btn-ghost btn-sm md:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-4 space-y-1" role="navigation" aria-label="Main">
          {navItems.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              onClick={() => handleNavClick(item.path)}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? 'bg-accent-dim text-accent'
                    : 'text-fg-secondary hover:bg-bg-tertiary hover:text-fg-primary'
                }`
              }
              aria-current={location.pathname === item.path ? 'page' : undefined}
            >
              <item.icon className="w-5 h-5 flex-shrink-0" />
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="p-4 border-t border-border">
          <div className="flex items-center gap-3 text-xs">
            <div
              className={`w-2.5 h-2.5 rounded-full ${
                connected ? 'bg-success' : 'bg-danger'
              }`}
            />
            <span className="text-fg-secondary">
              {connected ? 'Connected' : 'Disconnected'}
            </span>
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
            <h1 className="font-semibold text-lg hidden sm:block">
              {navItems.find((i) => i.path === location.pathname)?.label || 'Dashboard'}
            </h1>
          </div>

          <div className="flex items-center gap-4">
            <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-bg-tertiary text-xs text-fg-secondary">
              <span className={connected ? 'text-success' : 'text-danger'}>●</span>
              <span>{connected ? 'Live' : 'Offline'}</span>
            </div>

            {latestAlert && (
              <button
                className="relative btn-ghost"
                onClick={() => navigate(`/alerts/${latestAlert.id}`)}
              >
                <Bell className="w-5 h-5 text-warning" />
                <span className="absolute -top-1 -right-1 w-4 h-4 bg-danger text-xs rounded-full flex items-center justify-center">
                  1
                </span>
              </button>
            )}

            <div className="w-8 h-8 rounded-full bg-accent-dim flex items-center justify-center">
              <span className="text-xs font-medium text-accent">GS</span>
            </div>
          </div>
        </header>

        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}