import { Link } from 'react-router-dom';

export function NotFound() {
  return (
    <div className="flex flex-col items-center justify-center py-24 text-center">
      <p className="text-6xl font-bold text-primary-500">404</p>
      <h1 className="text-2xl font-bold text-dark-text mt-3">Page not found</h1>
      <p className="text-sm text-dark-muted mt-2">The page you requested does not exist in the GitShield dashboard.</p>
      <Link to="/IRM-dashboard" className="btn-primary mt-6">Back to dashboard</Link>
    </div>
  );
}

export default NotFound;
