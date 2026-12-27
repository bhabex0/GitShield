import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { User, Mail, Lock, Eye, EyeOff, AlertCircle, CheckCircle, Save, UserPlus, LogOut, Bell, Shield, Key, Globe, Moon, Sun, Monitor } from 'lucide-react';
import { useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';
import { toast } from 'react-hot-toast';

export function Profile() {
  const { user, updateUser, logout } = useAuthStore();
  const { theme, toggleTheme } = useThemeStore();
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [isSaving, setIsSaving] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);

  const {
    register,
    handleSubmit,
    watch,
    formState: { errors },
  } = useForm({
    defaultValues: {
      full_name: user?.full_name || '',
      email: user?.email || '',
      current_password: '',
      new_password: '',
      confirm_password: '',
    },
  });

  const onSubmit = async (data: { full_name: string; email: string; current_password: string; new_password: string; confirm_password: string }) => {
    setError('');
    setSaveSuccess(false);
    setIsSaving(true);
    try {
      await updateUser({
        full_name: data.full_name,
        email: data.email,
        ...(data.new_password && {
          current_password: data.current_password,
          new_password: data.new_password,
        }),
      });
      setSaveSuccess(true);
      toast.success('Profile updated successfully');
    } catch (err: any) {
      setError(err.message || 'Failed to update profile');
    } finally {
      setIsSaving(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    toast.success('Logged out successfully');
  };

  return (
    <div className="min-h-screen flex">
      {/* Sidebar placeholder - in real app this would be the Layout sidebar */}
      <div className="flex-1 flex items-center justify-center p-8 lg:p-12">
        <div className="w-full max-w-3xl">
          <div className="flex items-center justify-between mb-8">
            <h2 className="text-2xl font-bold text-dark-text">Profile Settings</h2>
            <div className="flex items-center gap-2">
              <button
                onClick={toggleTheme}
                className="p-2 rounded-lg hover:bg-dark-border transition-colors"
                aria-label="Toggle theme"
              >
                {theme === 'dark' ? (
                  <Sun className="w-5 h-5 text-yellow-400" />
                ) : theme === 'light' ? (
                  <Moon className="w-5 h-5 text-blue-400" />
                ) : (
                  <Monitor className="w-5 h-5 text-dark-muted" />
                )}
              </button>
            </div>
          </div>

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-6">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-sm">
                <AlertCircle className="w-5 h-5 flex-shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {saveSuccess && (
              <div className="flex items-center gap-2 p-3 bg-green-500/10 border border-green-500/20 rounded-lg text-green-400 text-sm">
                <CheckCircle className="w-5 h-5 flex-shrink-0" />
                <span>Profile updated successfully!</span>
              </div>
            )}

            <div className="card p-6">
              <h3 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                <User className="w-5 h-5" />
                Personal Information
              </h3>
              <div className="space-y-4">
                <div>
                  <label htmlFor="full_name" className="label">Full Name</label>
                  <div className="relative">
                    <input
                      {...register('full_name', {
                        required: 'Full name is required',
                        minLength: { value: 2, message: 'Name must be at least 2 characters' },
                      })}
                      type="text"
                      id="full_name"
                      className="input pl-10"
                      placeholder="Enter your full name"
                      autoComplete="name" />
                    <span className="absolute left-3 top-1/2 -translate-y-1/2 text-dark-muted">
                      <User className="w-5 h-5" />
                    </span>
                  </div>
                  {errors.full_name && (
                    <p className="text-sm text-red-400 mt-1">{errors.full_name.message}</p>
                  )}
                </div>

                <div>
                  <label htmlFor="email" className="label">Email Address</label>
                  <div className="relative">
                    <input
                      {...register('email', {
                        required: 'Email is required',
                        pattern: {
                          value: /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i,
                          message: 'Invalid email address',
                        },
                      })}
                      type="email"
                      id="email"
                      className="input pl-10"
                      placeholder="Enter your email"
                      autoComplete="email" />
                    <span className="absolute left-3 top-1/2 -translate-y-1/2 text-dark-muted">
                      <Mail className="w-5 h-5" />
                    </span>
                  </div>
                  {errors.email && (
                    <p className="text-sm text-red-400 mt-1">{errors.email.message}</p>
                  )}
                </div>

                <div className="flex items-center justify-between">
                  <div>
                    <label htmlFor="github_username" className="label">GitHub Username</label>
                    <div className="relative">
                      <input
                        type="text"
                        id="github_username"
                        className="input pl-10"
                        placeholder="GitHub username (optional)"
                        value={user?.github_username || ''}
                        readOnly />
                      <span className="absolute left-3 top-1/2 -translate-y-1/2 text-dark-muted">
                        <span className="w-5 h-5">
                          <svg viewBox="0 0 24 24" fill="currentColor">
                            <path d="M12 0C5.374 0 0 5.373 0 12c0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.361 3.497.994.076-.774.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.305-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23A11.509 11.509 0 0112 5.803c1.02.005 2.047.138 3.006.404 2.291-1.142 3.296-1.142 3.296-1.142.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576C20.566 21.797 24 17.3 24 12c0-6.627-5.373-12-12-12z" />
                          </svg>
                        </span>
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between">
              <button
                type="submit"
                disabled={isSaving}
                className="btn-primary w-full sm:w-auto py-3"
              >
                {isSaving ? (
                  <span className="flex items-center justify-center gap-2">
                    <svg className="animate-spin h-5 w-5" viewBox="0 0 24 24">
                      <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                      <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                    </svg>
                    Saving...
                  </span>
                ) : (
                  'Save Changes'
                )}
              </button>
            </div>
          </form>

          {/* Danger Zone */}
          <div className="card p-6 border border-red-500/30 bg-red-500/5">
            <h3 className="text-lg font-semibold text-red-400 mb-4 flex items-center gap-2">
              <span className="w-5 h-5">⚠</span>
              Danger Zone
            </h3>
            <p className="text-sm text-dark-muted mb-4">Once you delete your account, there is no going back. Please be certain.</p>
            <button
              onClick={handleLogout}
              className="btn-secondary text-red-400 hover:bg-red-500/10 border-red-500/30"
            >
              <LogOut className="w-4 h-4 mr-2" />
              Log Out
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Profile;