import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Bell, ChevronDown, LogOut, Menu, Moon, Monitor, Search, Sun, User as UserIcon, Settings as SettingsIcon, X } from 'lucide-react';
import { useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatRelativeTime } from '../types';

interface HeaderProps {
  onMenuClick?: () => void;
}

export function Header({ onMenuClick }: HeaderProps) {
  const { user, logout } = useAuthStore();
  const { theme, toggleTheme } = useThemeStore();
  const location = useLocation();
  const navigate = useNavigate();
  const [profileOpen, setProfileOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  const { data: notifications } = useApiData(() => api.getRecentNotifications(10), [location.pathname]);
  const notificationItems: any[] = notifications?.items || [];

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <header className="fixed top-0 left-0 right-0 h-12 bg-dark-card/80 backdrop-blur-glass border-b border-dark-border/50 z-40">
      <div className="flex items-center justify-between h-full px-3 lg:px-5">
        <button
          className="lg:hidden p-1.5 rounded-lg hover:bg-dark-border transition-colors mr-1"
          onClick={onMenuClick}
          aria-label="Toggle navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <Link to="/IRM-dashboard" className="flex items-center gap-1.5 px-1 py-0.5">
          <svg className="w-7 h-7 text-primary-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            <path d="M9 12l2 2 4-4" />
          </svg>
          <span className="font-bold text-base text-dark-text hidden sm:block">GitShield</span>
        </Link>

        <div className="hidden md:flex flex-1 max-w-xl mx-3">
          <Link to="/findings" className="relative w-full">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-4 h-4 text-dark-muted" />
            <span className="w-full flex items-center pl-9 pr-11 py-1.5 bg-dark-card border border-dark-border rounded-lg text-[12px] text-dark-muted">
              Search findings, repos...
            </span>
            <kbd className="absolute right-2.5 top-1/2 -translate-y-1/2 px-1.5 py-0 text-[10px] bg-dark-border text-dark-muted rounded">
              /
            </kbd>
          </Link>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            onClick={toggleTheme}
            className="p-1.5 rounded-lg hover:bg-dark-border transition-colors"
            aria-label="Toggle theme"
          >
            {theme === 'dark' ? (
              <Sun className="w-[18px] h-[18px] text-yellow-400" />
            ) : theme === 'light' ? (
              <Moon className="w-[18px] h-[18px] text-blue-400" />
            ) : (
              <Monitor className="w-[18px] h-[18px] text-dark-muted" />
            )}
          </button>

          <div className="relative">
            <button
              onClick={() => {
                setNotificationsOpen((v) => !v);
                setProfileOpen(false);
              }}
              className="relative p-1.5 rounded-lg hover:bg-dark-border transition-colors"
              aria-label={
                notificationItems.length > 0
                  ? `Notifications (${notificationItems.length})`
                  : 'Notifications'
              }
            >
              <Bell className="w-[18px] h-[18px] text-dark-muted" />
              {notificationItems.length > 0 && (
                <span className="absolute top-0.5 right-0.5 min-w-[14px] h-[14px] px-1 bg-red-600 text-white text-[9px] rounded-full flex items-center justify-center">
                  {notificationItems.length}
                </span>
              )}
            </button>
            {notificationsOpen && (
              <div className="absolute right-0 mt-2 w-80 bg-dark-card border border-dark-border rounded-xl shadow-lg py-2 z-50">
                <div className="px-4 py-3 border-b border-dark-border flex items-center justify-between">
                  <h3 className="font-medium text-dark-text">Recent activity</h3>
                  <button onClick={() => setNotificationsOpen(false)} aria-label="Close notifications">
                    <X className="w-4 h-4 text-dark-muted" />
                  </button>
                </div>
                <div className="max-h-96 overflow-y-auto">
                  {notificationItems.length === 0 ? (
                    <p className="px-4 py-6 text-sm text-dark-muted text-center">No recent notifications.</p>
                  ) : (
                    notificationItems.map((n, i) => (
                      <div key={i} className="px-4 py-3 hover:bg-dark-border/50 border-b border-dark-border/50 last:border-0">
                        <p className="text-sm text-dark-text">{String(n.event_type || 'event').replace(/_/g, ' ')}</p>
                        <p className="text-xs text-dark-muted">
                          {n.actor || 'system'} · {formatRelativeTime(n.event_time || n.created_at)}
                        </p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="relative">
            <button
              onClick={() => {
                setProfileOpen((v) => !v);
                setNotificationsOpen(false);
              }}
              className="flex items-center gap-1.5 p-1.5 rounded-lg hover:bg-dark-border transition-colors"
              aria-label={`Profile menu: ${user?.full_name || user?.name || user?.username || 'User'}, ${user?.role || 'viewer'}`}
            >
              <div className="w-7 h-7 rounded-full bg-primary-500/20 flex items-center justify-center">
                <UserIcon className="w-3.5 h-3.5 text-primary-400" />
              </div>
              <div className="hidden md:block text-left">
                <p className="text-xs font-medium text-dark-text">{user?.full_name || user?.name || user?.username || 'User'}</p>
                <p className="text-[10px] text-dark-muted">{user?.role || 'viewer'}</p>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-dark-muted" />
            </button>
            {profileOpen && (
              <div className="absolute right-0 mt-2 w-56 bg-dark-card border border-dark-border rounded-xl shadow-lg py-2 z-50">
                <div className="px-4 py-3 border-b border-dark-border">
                  <p className="font-medium text-dark-text">{user?.full_name || user?.name || user?.username}</p>
                  <p className="text-sm text-dark-muted">{user?.email || 'No email'}</p>
                  <p className="text-xs text-dark-muted mt-1">{user?.role}</p>
                </div>
                <Link to="/profile" className="dropdown-item" onClick={() => setProfileOpen(false)}>
                  <UserIcon className="w-4 h-4" /> Profile
                </Link>
                <Link to="/settings" className="dropdown-item" onClick={() => setProfileOpen(false)}>
                  <SettingsIcon className="w-4 h-4" /> Settings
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

export default Header;
