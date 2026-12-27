import { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAuth, useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';
import { Menu, X, Sun, Moon, Monitor, Bell, User, LogOut, ChevronDown, Search, Command, Settings } from 'lucide-react';

export function Header() {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useThemeStore();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  const handleLogout = async () => {
    await useAuthStore.getState().logout();
  };

  const isActive = (path: string) => location.pathname === path;

  return (
    <header className="fixed top-0 left-0 right-0 h-12 bg-dark-card/80 backdrop-blur-glass border-b border-dark-border/50 z-40">
      <div className="flex items-center justify-between h-full px-3 lg:px-5">
        {/* Mobile menu toggle */}
        <button
          className="lg:hidden p-1.5 rounded-lg hover:bg-dark-border transition-colors"
          onClick={() => setSidebarOpen(!sidebarOpen)}
          aria-label="Toggle menu"
        >
          {sidebarOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>

        {/* Logo */}
        <Link to="/dashboard" className="flex items-center gap-1.5 px-1 py-0.5">
          <svg className="w-7 h-7 text-primary-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="M9 12l2 2 4-4" />
          </svg>
          <span className="font-bold text-base text-dark-text hidden sm:block">GitShield</span>
        </Link>

        {/* Search */}
        <div className="hidden md:flex flex-1 max-w-xl mx-3">
          <div className="relative w-full">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
            <input
              type="search"
              placeholder="Search findings, repos, scans... (⌘K)"
              aria-label="Search findings, repositories and scans"
              className="w-full pl-9 pr-11 py-1.5 bg-dark-card border border-dark-border rounded-lg text-[12px] text-dark-text placeholder-dark-muted focus:outline-none focus:ring-2 focus:ring-primary-500 focus:border-primary-500 transition-all"
              onClick={() => setSearchOpen(true)}
              readOnly
            />
            <kbd className="absolute right-2.5 top-1/2 -translate-y-1/2 px-1.5 py-0 text-[10px] bg-dark-border text-dark-muted rounded">
              ⌘K
            </kbd>
          </div>
        </div>

        {/* Right side actions */}
        <div className="flex items-center gap-1.5">
          {/* Theme toggle */}
          <button
            onClick={toggleTheme}
            className="p-2 rounded-lg hover:bg-dark-border transition-colors"
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
          >
            {theme === 'dark' ? (
              <Sun className="w-[18px] h-[18px] text-yellow-400" />
            ) : theme === 'light' ? (
              <Moon className="w-[18px] h-[18px] text-blue-400" />
            ) : (
              <Monitor className="w-[18px] h-[18px] text-dark-muted" />
            )}
          </button>

          {/* Notifications */}
          <div className="relative">
            <button
              onClick={() => setNotificationsOpen(!notificationsOpen)}
              className="relative p-1.5 rounded-lg hover:bg-dark-border transition-colors"
              aria-label="Notifications (3)"
            >
              <Bell className="w-[18px] h-[18px] text-dark-muted" />
              <span className="absolute top-0.5 right-0.5 min-w-[14px] h-[14px] px-1 bg-red-600 text-white text-[9px] rounded-full flex items-center justify-center">
                3
              </span>
            </button>

            {notificationsOpen && (
              <div className="absolute right-0 mt-2 w-80 bg-dark-card border border-dark-border rounded-xl shadow-lg py-2 z-50">
                <div className="px-4 py-3 border-b border-dark-border flex items-center justify-between">
                  <h3 className="font-medium text-dark-text">Notifications</h3>
                  <button className="text-xs text-primary-400 hover:text-primary-300">Mark all read</button>
                </div>
                <div className="max-h-96 overflow-y-auto">
                  {[
                    { title: 'Critical finding detected', time: '2m ago', type: 'critical' },
                    { title: 'Scan completed', time: '15m ago', type: 'info' },
                    { title: 'New repository added', time: '1h ago', type: 'success' },
                  ].map((n, i) => (
                    <div key={i} className="px-4 py-3 hover:bg-dark-border/50 border-b border-dark-border/50 last:border-0">
                      <p className="text-sm text-dark-text">{n.title}</p>
                      <p className="text-xs text-dark-muted">{n.time}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Profile menu */}
          <div className="relative">
            <button
              onClick={() => setProfileOpen(!profileOpen)}
              className="flex items-center gap-1.5 p-1.5 rounded-lg hover:bg-dark-border transition-colors"
              aria-label={`Profile menu: ${user?.full_name || user?.username || 'User'}, ${user?.role || 'viewer'}`}
            >
              <div className="w-7 h-7 rounded-full bg-primary-500/20 flex items-center justify-center">
                <User className="w-3.5 h-3.5 text-primary-400" />
              </div>
              <div className="hidden md:block text-left">
                <p className="text-xs font-medium text-dark-text">{user?.full_name || user?.username}</p>
                <p className="text-[10px] text-dark-muted">{user?.role}</p>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-dark-muted" />
            </button>

            {profileOpen && (
              <div className="absolute right-0 mt-2 w-56 bg-dark-card border border-dark-border rounded-xl shadow-lg py-2 z-50">
                <div className="px-4 py-3 border-b border-dark-border">
                  <p className="font-medium text-dark-text">{user?.full_name || user?.username}</p>
                  <p className="text-sm text-dark-muted">{user?.email}</p>
                  <p className="text-xs text-dark-muted mt-1">{user?.role}</p>
                </div>
                <Link to="/profile" className="dropdown-item" onClick={() => setProfileOpen(false)}>
                  <User className="w-4 h-4" /> Profile
                </Link>
                <Link to="/settings" className="dropdown-item" onClick={() => setProfileOpen(false)}>
                  <Settings className="w-4 h-4" /> Settings
                </Link>
                <div className="dropdown-divider" />
                <button onClick={handleLogout} className="dropdown-item w-full text-left text-red-400 hover:bg-red-500/10">
                  <LogOut className="w-4 h-4" /> Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}