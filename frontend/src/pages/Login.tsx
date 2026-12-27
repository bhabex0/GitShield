import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { Github, Lock, Eye, EyeOff, AlertCircle, CheckCircle, Sun, Moon, Monitor } from 'lucide-react';
import { useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';

export function Login() {
  const navigate = useNavigate();
  const { login, checkAuth } = useAuthStore();
  const { theme, toggleTheme } = useThemeStore();
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm({
    defaultValues: {
      username: '',
      password: '',
      remember: false,
    },
  });

  const onSubmit = async (data: { username: string; password: string; remember: boolean }) => {
    setError('');
    setIsLoading(true);
    try {
      await login(data.username, data.password);
      navigate('/dashboard');
    } catch (err: any) {
      setError(err.message || 'Invalid credentials');
    } finally {
      setIsLoading(false);
    }
  };

  const handleDemoLogin = async (role: 'admin' | 'analyst' | 'viewer') => {
    setError('');
    setIsLoading(true);
    try {
      const tokens = {
        admin: 'irm-admin-token',
        analyst: 'irm-analyst-token',
        viewer: 'irm-viewer-token',
      };
      // In demo mode, we just set the token directly
      localStorage.setItem('auth_token', tokens[role]);
      await checkAuth();
      navigate('/dashboard');
    } catch (err) {
      console.error(err);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex">
      {/* Left side - Brand */}
      <div className="hidden lg:flex lg:w-1/2 bg-gradient-to-br from-primary-600 via-primary-700 to-primary-900 p-12 flex flex-col items-center justify-center relative overflow-hidden">
        <div className="absolute inset-0 bg-[url('/grid.svg')] opacity-5" />
        <div className="relative z-10 max-w-xl">
          <div className="flex items-center gap-3 mb-8">
            <svg className="w-12 h-12 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            <span className="text-3xl font-bold text-white">GitShield</span>
          </div>
          <h1 className="text-4xl lg:text-5xl font-bold text-white mb-6 leading-tight">
            Enterprise Data Leakage<br />Monitoring Platform
          </h1>
          <p className="text-xl text-primary-100 mb-10 max-w-lg leading-relaxed">
            Comprehensive security scanning across code, containers, cloud, and AI.
            Detect secrets, vulnerabilities, and compliance violations before they become breaches.
          </p>
          <div className="flex flex-wrap gap-4">
            <div className="flex items-center gap-3 p-4 bg-white/10 rounded-xl backdrop-blur-sm border border-white/10">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-white">Secret Detection</span>
            </div>
            <div className="flex items-center gap-3 p-4 bg-white/10 rounded-xl backdrop-blur-sm border border-white/10">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-white">SAST/DAST</span>
            </div>
            <div className="flex items-center gap-3 p-4 bg-white/10 rounded-xl backdrop-blur-sm border border-white/10">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-white">Compliance</span>
            </div>
            <div className="flex items-center gap-3 p-4 bg-white/10 rounded-xl backdrop-blur-sm border border-white/10">
              <CheckCircle className="w-5 h-5 text-green-400" />
              <span className="text-white">AI Remediation</span>
            </div>
          </div>
        </div>
      </div>

      {/* Right side - Login form */}
      <div className="flex-1 flex items-center justify-center p-8 lg:p-12">
        <div className="w-full max-w-md">
          <div className="flex items-center justify-between mb-8">
            <h2 className="text-2xl font-bold text-dark-text">Welcome back</h2>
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

          <form onSubmit={handleSubmit(onSubmit)} className="space-y-5">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-sm">
                <AlertCircle className="w-5 h-5 flex-shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div>
              <label htmlFor="username" className="label">Username or Email</label>
              <div className="relative">
                <input
                  {...register('username', {
                    required: 'Username is required',
                    minLength: { value: 3, message: 'Username must be at least 3 characters' },
                  })}
                  type="text"
                  id="username"
                  className="input pl-10"
                  placeholder="Enter your username"
                  autoComplete="username" />
                <span className="absolute left-3 top-1/2 -translate-y-1/2 text-dark-muted">
                  <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 01-7 7h10a7 7 0 01-7 7z" />
                  </svg>
                </span>
              </div>
              {errors.username && (
                <p className="text-sm text-red-400 mt-1">{errors.username.message}</p>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between">
                <label htmlFor="password" className="label">Password</label>
                <a href="#" className="text-sm text-primary-400 hover:text-primary-300">Forgot?</a>
              </div>
              <div className="relative">
                <input
                  {...register('password', {
                    required: 'Password is required',
                    minLength: { value: 8, message: 'Password must be at least 8 characters' },
                  })}
                  type={showPassword ? 'text' : 'password'}
                  id="password"
                  className="input pl-10 pr-10"
                  placeholder="Enter your password"
                  autoComplete="current-password" />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-3 top-1/2 -translate-y-1/2 w-6 h-6 flex items-center justify-center text-dark-muted hover:text-dark-text"
                >
                  {showPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                </button>
              </div>
              {errors.password && (
                <p className="text-sm text-red-400 mt-1">{errors.password.message}</p>
              )}
            </div>

            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  {...register('remember')}
                  type="checkbox"
                  className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                />
                <span className="text-sm text-dark-muted">Remember me</span>
              </label>
            </div>

            <button
              type="submit"
              disabled={isLoading}
              className="btn-primary w-full py-3"
            >
              {isLoading ? (
                <span className="flex items-center justify-center gap-2">
                  <svg className="animate-spin h-5 w-5" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                  </svg>
                  Signing in...
                </span>
              ) : (
                'Sign in'
              )}
            </button>
          </form>

          <div className="mt-6">
            <div className="relative">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-dark-border" />
              </div>
              <div className="relative flex justify-center text-sm">
                <span className="px-2 bg-dark-bg text-dark-muted">Or continue with</span>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3 mt-6">
              <button
                type="button"
                onClick={() => handleDemoLogin('admin')}
                disabled={isLoading}
                className="btn-secondary flex items-center justify-center gap-2 py-2"
              >
                <svg className="w-5 h-5" viewBox="0 0 24 24" fill="currentColor">
                  <path d="M12 0C5.374 0 0 5.373 0 12c0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.361 3.497.994.076-.774.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.305-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23A11.509 11.509 0 0112 5.803c1.02.005 2.047.138 3.006.404 2.291-1.142 3.296-1.23 3.296-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576C20.566 21.797 24 17.3 24 12c0-6.627-5.373-12-12-12z" />
                </svg>
                <span>GitHub</span>
              </button>
              <button
                type="button"
                onClick={() => handleDemoLogin('analyst')}
                disabled={isLoading}
                className="btn-secondary flex items-center justify-center gap-2 py-2"
              >
                <Lock className="w-5 h-5" />
                <span>Analyst</span>
              </button>
              <button
                type="button"
                onClick={() => handleDemoLogin('viewer')}
                disabled={isLoading}
                className="btn-secondary flex items-center justify-center gap-2 py-2"
              >
                <Eye className="w-5 h-5" />
                <span>Viewer</span>
              </button>
            </div>

            <p className="mt-6 text-center text-sm text-dark-muted">
              Demo mode: Use the buttons above to login with different roles
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Login;