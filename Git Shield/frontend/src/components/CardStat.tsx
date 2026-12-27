import type { ComponentType, CSSProperties } from 'react';

interface CardStatProps {
  label: string;
  value: string | number;
  change?: string;
  positive?: boolean;
  icon?: ComponentType<{ className?: string; style?: CSSProperties }>;
  color?: string;
  trend?: 'up' | 'down' | 'neutral';
}

export function CardStat({ label, value, change, positive, icon: Icon, color = '#0ea5e9', trend }: CardStatProps) {
  const backgroundColor = `${color}20`;
  return (
    <div className="card px-3 py-2.5 hover:shadow-card-hover transition-shadow duration-300">
      <div className="flex items-center justify-between gap-2">
        <div>
          <p className="text-[9px] uppercase tracking-wider text-dark-muted">{label}</p>
          <p className="text-xl font-bold text-dark-text leading-tight">{value}</p>
        </div>
        <div className="p-1.5 rounded-lg flex-shrink-0" style={{ backgroundColor }}>
          {Icon ? <Icon className="w-3.5 h-3.5" style={{ color }} /> : <span className="w-3.5 h-3.5 block" style={{ color }} />}
        </div>
      </div>
      {change && (
        <p className={`text-[10px] flex items-center gap-1 mt-1 ${positive ? 'text-green-400' : 'text-red-400'}`}>
          {trend === 'up' ? '↑' : trend === 'down' ? '↓' : trend === 'neutral' ? '→' : ''} {change}
        </p>
      )}
    </div>
  );
}

export default CardStat;
