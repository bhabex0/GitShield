import { Link } from 'react-router-dom';
import { Home, RefreshCw } from 'lucide-react';

export function NotFound() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-dark-bg">
      <div className="text-center px-6">
        <div className="text-9xl font-bold text-dark-border mb-4">404</div>
        <h1 className="text-3xl font-bold text-dark-text mb-4">Page Not Found</h1>
        <p className="text-dark-muted mb-8 max-w-md mx-auto">
          The page you're looking for doesn't exist or has been moved.
        </p>
        <div className="flex flex-col sm:flex-row gap-4 justify-center">
          <Link to="/" className="btn-primary">
            <Home className="w-4 h-4 mr-2" />
            Go Home
          </Link>
          <button onClick={() => window.history.back()} className="btn-secondary">
            <RefreshCw className="w-4 h-4 mr-2" />
            Go Back
          </button>
        </div>
      </div>
    </div>
  );
}

export default NotFound;