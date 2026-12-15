import { ReactNode } from 'react';

interface CardStatProps {
  label: string;
  value: string | number;
  change?: string;
  positive?: boolean;
  icon: React.ComponentType<{ className?: string }>;
  color: string;
  trend?: 'up' | 'down' | 'neutral';
}

export function CardStat({ label, value, change, positive, icon: Icon, color, trend }: CardStatProps) {
  return (
    <div className="card p-6 hover:shadow-card-hover transition-shadow duration-300">
      <div className="flex items-start justify-between mb-4">
        <div className="p-3 rounded-xl" style={{ backgroundColor: `${color}20` }}>
          <Icon className="w-6 h-6" style={{ color }} />
        </div>
        {Icon && <span className="text-dark-muted text-sm">{Icon}</span>}
      </div>
      <div className="mb-2">
        <p className="text-3xl font-bold text-dark-text">{value}</p>
        {change && (
          <p className={`text-sm flex items-center gap-1 mt-1 ${positive ? 'text-green-400' : 'text-red-400'}`}>
            {trend === 'up' ? '↑' : trend === 'down' ? '↓' : '→'} {change}
          </p>
        )}
      </div>
      <p className="text-sm text-dark-muted">{label}</p>
    </div>
  );
}

export default CardStat;