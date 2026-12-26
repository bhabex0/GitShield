import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';

interface ChartProps {
  data: any[];
  type?: 'line' | 'area' | 'bar' | 'pie';
  xKey: string;
  yKey?: string;
  yKeys?: string | string[];
  nameKey?: string;
  colors?: string[];
  height?: number;
  showLegend?: boolean;
  showGrid?: boolean;
  showTooltip?: boolean;
}

// Brand-aligned chart palette: GitShield cyan + indigo anchor the series,
// semantic colors stay for status-driven charts (old #a855f7/#0ea5e9 retired).
const DEFAULT_COLORS = ['#22d3ee', '#ef4444', '#f97316', '#eab308', '#22c55e', '#6366f1', '#c084fc', '#ec4899'];

export function Chart({
  data,
  type = 'line',
  xKey,
  yKey,
  yKeys,
  nameKey = 'name',
  colors = DEFAULT_COLORS,
  height = 300,
  showLegend = true,
  showGrid = true,
  showTooltip = true,
}: ChartProps) {
  if (!data || data.length === 0) {
    return (
      <div style={{ height }} className="flex items-center justify-center bg-dark-card/50 rounded-xl border border-dark-border">
        <p className="text-dark-muted">No data available</p>
      </div>
    );
  }

  const keys = Array.isArray(yKeys) ? yKeys : typeof yKeys === 'string' ? [yKeys] : yKey ? [yKey] : [];
  const colorFor = (_key: string, index: number): string => colors[index % colors.length] || '#0ea5e9';

  if (type === 'pie') {
    return (
      <ResponsiveContainer width="100%" height={height}>
        <PieChart>
          <Pie data={data} dataKey={keys[0] || 'value'} nameKey={nameKey} cx="50%" cy="50%" innerRadius={55} outerRadius={95} label>
            {data.map((_, index) => (
              <Cell key={index} fill={colors[index % colors.length]} />
            ))}
          </Pie>
          {showTooltip && <Tooltip />}
          {showLegend && <Legend />}
        </PieChart>
      </ResponsiveContainer>
    );
  }

  if (type === 'bar') {
    return (
      <ResponsiveContainer width="100%" height={height}>
        <BarChart data={data}>
          {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
          <XAxis dataKey={xKey} tick={{ fill: '#94a3b8', fontSize: 12 }} />
          <YAxis tick={{ fill: '#94a3b8', fontSize: 12 }} allowDecimals={false} />
          {showTooltip && <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />}
          {showLegend && <Legend />}
          {keys.map((key, index) => (
            <Bar key={key} dataKey={key} fill={colorFor(key, index)} radius={[4, 4, 0, 0]} isAnimationActive={false} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    );
  }

  if (type === 'area') {
    return (
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={data}>
          {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
          <XAxis dataKey={xKey} tick={{ fill: '#94a3b8', fontSize: 12 }} />
          <YAxis tick={{ fill: '#94a3b8', fontSize: 12 }} allowDecimals={false} />
          {showTooltip && <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />}
          {showLegend && <Legend />}
          {keys.map((key, index) => (
            <Area
              key={key}
              type="monotone"
              dataKey={key}
              stroke={colorFor(key, index)}
              fill={colorFor(key, index)}
              fillOpacity={0.25}
              isAnimationActive={false}
            />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    );
  }

  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data}>
        {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
        <XAxis dataKey={xKey} tick={{ fill: '#94a3b8', fontSize: 12 }} />
        <YAxis tick={{ fill: '#94a3b8', fontSize: 12 }} allowDecimals={false} />
        {showTooltip && <Tooltip contentStyle={{ background: '#1e293b', border: '1px solid #334155', borderRadius: 8 }} />}
        {showLegend && <Legend />}
        {keys.map((key, index) => (
          <Line key={key} type="monotone" dataKey={key} stroke={colorFor(key, index)} strokeWidth={2} isAnimationActive={false} />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}

export default Chart;
