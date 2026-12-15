import { LineChart, Line, AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, ComposedChart } from 'recharts';

interface ChartProps {
  data: any[];
  type?: 'line' | 'area' | 'bar' | 'pie' | 'composed';
  xKey: string;
  yKeys: string | string[];
  colors?: string[];
  height?: number;
  showLegend?: boolean;
  showGrid?: boolean;
  showTooltip?: boolean;
  xAxisLabel?: string;
  yAxisLabel?: string;
  strokeWidth?: number;
  dot?: boolean;
}

const DEFAULT_COLORS = [
  '#0ea5e9', // primary
  '#ef4444', // critical
  '#f97316', // high
  '#eab308', // medium
  '#22c55e', // low
  '#3b82f6', // info
  '#a855f7', // purple
  '#ec4899', // pink
];

export function Chart({ 
  data, 
  type = 'line', 
  xKey, 
  yKeys, 
  colors = DEFAULT_COLORS,
  height = 300,
  showLegend = true,
  showGrid = true,
  showTooltip = true,
  xAxisLabel,
  yAxisLabel,
  strokeWidth = 2,
  dot = false,
}: ChartProps) {
  const yKeyArray = Array.isArray(yKeys) ? yKeys : [yKeys];
  const colorMap = yKeyArray.reduce((acc, key, i) => ({ ...acc, [key]: colors[i % colors.length] }), {} as Record<string, string>);

  const customTooltip = ({ active, payload, label }: any) => {
    if (!active || !payload) return null;
    return (
      <div className="bg-dark-card border border-dark-border rounded-lg shadow-lg p-3 min-w-[200px]">
        <p className="font-medium text-dark-text mb-2">{label}</p>
        {payload.map((entry: any, index: number) => (
          <div key={index} className="flex items-center gap-2 text-sm">
            <span className="w-3 h-3 rounded-full" style={{ backgroundColor: colorMap[entry.name] || colors[index % colors.length] }} />
            <span className="font-medium text-dark-text">{entry.name}:</span>
            <span className="text-dark-muted">{entry.value?.toLocaleString()}</span>
          </div>
        ))}
      </div>
    );
  };

  const CustomDot = ({ cx, cy, stroke, fill, ...props }: any) => (
    <circle
      cx={cx}
      cy={cy}
      r={4}
      stroke={stroke}
      strokeWidth={2}
      fill={fill}
      {...props}
    />
  );

  if (!data || data.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center bg-dark-card/50 rounded-xl border border-dark-border">
        <p className="text-dark-muted">No data available</p>
      </div>
    );
  }

  const commonProps = {
    data,
    width: '100%',
    height,
    margin: { top: 20, right: 30, left: 20, bottom: 20 },
  };

  switch (type) {
    case 'line':
      return (
        <ResponsiveContainer {...commonProps}>
          <LineChart>
            {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
            <XAxis 
              dataKey={xKey} 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: xAxisLabel, position: 'insideBottom', offset: -10, fill: '#94a3b8', fontSize: 11 }}
            />
            <YAxis 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: yAxisLabel, angle: -90, position: 'insideLeft', offset: 20, fill: '#94a3b8', fontSize: 11 }}
            />
            {showTooltip && <Tooltip content={<CustomTooltip />} />}
            {showLegend && <Legend />}
            {yKeyArray.map((key, i) => (
              <Line
                key={key}
                type="monotone"
                dataKey={key}
                stroke={colorMap[key] || colors[i % colors.length]}
                strokeWidth={strokeWidth}
                dot={dot ? CustomDot : false}
                activeDot={{ r: 6 }}
                isAnimationActive={false}
              />
            ))}
          </LineChart>
        </ResponsiveContainer>
      );

    case 'area':
      return (
        <ResponsiveContainer {...commonProps}>
          <AreaChart>
            {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
            <XAxis 
              dataKey={xKey} 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: xAxisLabel, position: 'insideBottom', offset: -10, fill: '#94a3b8', fontSize: 11 }}
            />
            <YAxis 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: yAxisLabel, angle: -90, position: 'insideLeft', offset: 20, fill: '#94a3b8', fontSize: 11 }}
            />
            {showTooltip && <Tooltip content={<CustomTooltip />} />}
            {showLegend && <Legend />}
            {yKeyArray.map((key, i) => (
              <Area
                key={key}
                type="monotone"
                dataKey={key}
                stroke={colorMap[key] || colors[i % colors.length]}
                fill={colorMap[key] || colors[i % colors.length]}
                fillOpacity={0.3}
                strokeWidth={strokeWidth}
                isAnimationActive={false}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      );

    case 'bar':
      return (
        <ResponsiveContainer {...commonProps}>
          <BarChart layout="vertical">
            {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" horizontal={false} />}
            <XAxis 
              type="number"
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: yAxisLabel, position: 'insideTop', offset: -30, fill: '#94a3b8', fontSize: 11 }}
            />
            <YAxis 
              type="category"
              dataKey={xKey}
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              width={100}
              label={{ value: xAxisLabel, position: 'insideRight', offset: 20, fill: '#94a3b8', fontSize: 11 }}
            />
            {showTooltip && <Tooltip content={<CustomTooltip />} />}
            {showLegend && <Legend />}
            {yKeyArray.map((key, i) => (
              <Bar
                key={key}
                dataKey={key}
                fill={colorMap[key] || colors[i % colors.length]}
                radius={[4, 4, 0, 0]}
                maxBarSize={40}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      );

    case 'pie':
      return (
        <ResponsiveContainer {...commonProps}>
          <PieChart>
            <Pie
              data={data}
              cx="50%"
              cy="50%"
              innerRadius={60}
              outerRadius={100}
              dataKey={yKeyArray[0]}
              nameKey={xKey}
              label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(1)}%`}
              labelLine={false}
            >
              {data.map((entry: any, i: number) => (
                <Cell key={`cell-${i}`} fill={colorMap[entry[xKey]] || colors[i % colors.length]} />
              ))}
            </Pie>
            <Tooltip />
            <Legend />
          </PieChart>
        </ResponsiveContainer>
      );

    case 'composed':
      return (
        <ResponsiveContainer {...commonProps}>
          <ComposedChart>
            {showGrid && <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />}
            <XAxis 
              dataKey={xKey} 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: xAxisLabel, position: 'insideBottom', offset: -10, fill: '#94a3b8', fontSize: 11 }}
            />
            <YAxis 
              tick={{ fill: '#94a3b8', fontSize: 12 }}
              axisLine={{ stroke: '#334155' }}
              tickLine={false}
              label={{ value: yAxisLabel, angle: -90, position: 'insideLeft', offset: 20, fill: '#94a3b8', fontSize: 11 }}
            />
            {showTooltip && <Tooltip content={<CustomTooltip />} />}
            {showLegend && <Legend />}
            {yKeyArray.map((key, i) => (
              <Line
                key={key}
                type="monotone"
                dataKey={key}
                stroke={colorMap[key] || colors[i % colors.length]}
                strokeWidth={strokeWidth}
                dot={dot ? CustomDot : false}
                isAnimationActive={false}
              />
            ))}
          </ComposedChart>
        </ResponsiveContainer>
      );

    default:
      return null;
  }
}

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload) return null;
  return (
    <div className="bg-dark-card border border-dark-border rounded-lg shadow-lg p-3 min-w-[200px]">
      <p className="font-medium text-dark-text mb-2">{label}</p>
      {payload.map((entry: any, index: number) => (
        <div key={index} className="flex items-center gap-2 text-sm">
          <span className="w-3 h-3 rounded-full" style={{ backgroundColor: DEFAULT_COLORS[index % DEFAULT_COLORS.length] }} />
          <span className="font-medium text-dark-text">{entry.name}:</span>
          <span className="text-dark-muted">{entry.value?.toLocaleString()}</span>
        </div>
      ))}
    </div>
  );
}

export function Sparklines({ data, color = '#0ea5e9', height = 40 }: { data: number[]; color?: string; height?: number }) {
  if (!data || data.length === 0) return null;
  
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data.map((value, index) => ({ value, index }))} margin={{ top: 5, right: 5, left: 5, bottom: 5 }}>
        <defs>
          <linearGradient id="sparkline-gradient" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity={0.3} />
            <stop offset="100%" stopColor={color} stopOpacity={0} />
          </linearGradient>
        </defs>
        <Area
          type="monotone"
          dataKey="value"
          stroke={color}
          strokeWidth={1.5}
          fill="url(#sparkline-gradient)"
          isAnimationActive={false}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function MetricCard({ 
  title, 
  value, 
  change, 
  positive, 
  icon: Icon, 
  color = '#0ea5e9',
  sparklineData,
}: {
  title: string;
  value: string | number;
  change?: string;
  positive?: boolean;
  icon: React.ComponentType<{ className?: string }>;
  color?: string;
  sparklineData?: number[];
}) {
  return (
    <div className="card p-6">
      <div className="flex items-start justify-between mb-4">
        <div className="p-3 rounded-xl" style={{ backgroundColor: `${color}20` }}>
          <Icon className="w-6 h-6" style={{ color }} />
        </div>
        {icon && <span className="text-dark-muted text-sm">{icon}</span>}
      </div>
      <div className="mb-2">
        <p className="text-3xl font-bold text-dark-text">{value}</p>
        {change && (
          <p className={`text-sm flex items-center gap-1 ${positive ? 'text-green-400' : 'text-red-400'}`}>
            {positive ? '↑' : '↓'} {change}
          </p>
        )}
      </div>
      <p className="text-sm text-dark-muted">{title}</p>
      {sparklineData && (
        <div className="mt-4 h-16">
          <Sparklines data={sparklineData} color="#0ea5e9" height={40} />
        </div>
      )}
    </div>
  );
}

export default Chart;