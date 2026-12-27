import type { ReactNode } from 'react';

interface LoadingSpinnerProps {
  size?: 'sm' | 'md' | 'lg' | 'xl';
  className?: string;
  color?: 'primary' | 'white' | 'current';
}

export function LoadingSpinner({ size = 'md', className = '', color = 'primary' }: LoadingSpinnerProps) {
  const sizeClasses = {
    sm: 'w-4 h-4 border-2',
    md: 'w-8 h-8 border-3',
    lg: 'w-12 h-12 border-4',
    xl: 'w-16 h-16 border-4',
  };
  const colorClasses = {
    primary: 'border-primary-600 border-t-transparent',
    white: 'border-white border-t-transparent',
    current: 'border-current border-t-transparent',
  };
  return (
    <span
      role="status"
      aria-label="Loading"
      className={`inline-block animate-spin rounded-full ${sizeClasses[size]} ${colorClasses[color]} ${className}`}
    />
  );
}

export function LoadingOverlay({
  children,
  isLoading,
  message,
}: {
  children: ReactNode;
  isLoading: boolean;
  message?: string;
}) {
  if (!isLoading) return <>{children}</>;
  return (
    <div className="relative">
      {children}
      <div className="absolute inset-0 bg-dark-bg/80 backdrop-blur-sm flex items-center justify-center z-50">
        <div className="bg-dark-card/95 rounded-xl p-8 max-w-md w-full mx-4 text-center shadow-2xl border border-dark-border">
          <LoadingSpinner size="lg" className="mx-auto mb-4" />
          <p className="text-dark-text">{message || 'Loading...'}</p>
        </div>
      </div>
    </div>
  );
}

export default LoadingSpinner;
