import { ReactNode } from 'react';
import { ChevronUp, ChevronDown, Eye, Edit, Trash2, MoreVertical, Flag, Share2, CheckCircle, X } from 'lucide-react';
import { formatRelativeTime, formatSeverity, getSeverityColor, SEVERITY_ORDER, SEVERITY_COLORS } from '../../types';

interface Column<T> {
  key: string;
  header: string;
  width?: string;
  minWidth?: string;
  align?: 'left' | 'center' | 'right';
  render?: (value: any, row: any, index: number) => React.ReactNode;
}

interface FindingsTableProps<T> {
  columns: Array<{ key: string; header: string; width?: string; minWidth?: string; align?: 'left' | 'center' | 'right'; render?: (value: any, row: any, index: number) => React.ReactNode }>;
  data: any[];
  sortConfig?: { key: string; direction: 'asc' | 'desc' };
  onSort?: (key: string) => void;
  selectedRows?: Set<string>;
  onRowSelect?: (id: string, selected: boolean) => void;
  onSelectAll?: (selected: boolean) => void;
  renderCell?: (column: any, row: any, index: number) => React.ReactNode;
  emptyMessage?: string;
  loading?: boolean;
  rowKey?: string | ((row: any) => string);
}

export function FindingsTable<T extends Record<string, any>>({
  columns,
  data,
  sortConfig,
  onSort,
  selectedRows = new Set(),
  onRowSelect,
  onSelectAll,
  renderCell,
  emptyMessage = 'No findings available',
  loading = false,
  rowKey = 'id',
}: any) {
  const sortedData = data; // Sorting handled by parent

  const getRowKey = (row: any) => {
    return String(row.id || row.finding_id || row.rule_id || Math.random());
  };

  const isSelected = (row: any) => selectedRows.has(getRowKey(row));
  const allSelected = data.length > 0 && data.every(row => selectedRows.has(getRowKey(row)));
  const someSelected = data.some(row => selectedRows.has(getRowKey(row)));

  const handleSelectAll = (checked: boolean) => {
    if (checked) {
      data.forEach(row => selectedRows.add(getRowKey(row)));
    } else {
      selectedRows.clear();
    }
  };

  const handleRowClick = (row: any, checked: boolean) => {
    const key = getRowKey(row);
    if (checked) {
      selectedRows.add(key);
    } else {
      selectedRows.delete(key);
    }
  };

  if (loading) {
    return (
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr>
              {columns.map(col => (
                <th key={col.key} className="px-4 py-3 text-left text-xs font-semibold text-dark-muted uppercase tracking-wider bg-dark-card/50 border-b border-dark-border">
                  {col.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[1, 2, 3, 4, 5].map(i => (
              <tr key={i} className="animate-pulse">
                {columns.map(col => (
                  <td key={col.key} className="px-4 py-4">
                    <div className="skeleton h-4 w-3/4 rounded" />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  const STATUS_COLORS: Record<string, string> = {
    new: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
    triaged: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
    investigating: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
    remediated: 'bg-green-500/20 text-green-400 border-green-500/30',
    false_positive: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
    risk_accepted: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  };

  return (
    <div className="overflow-x-auto rounded-xl border border-dark-border">
      <table className="w-full">
        <thead>
          <tr>
            <th className="px-4 py-3 text-left text-xs font-semibold text-dark-muted uppercase tracking-wider bg-dark-card/50 border-b border-dark-border w-12">
              <input
                type="checkbox"
                checked={data.length > 0 && data.every(row => selectedRows.has(row.id || row.finding_id || row.rule_id || Math.random().toString()))}
                indeterminate={data.length > 0 && data.some(row => selectedRows.has(row.id || row.finding_id || row.rule_id || Math.random().toString())) && !data.every(row => selectedRows.has(row.id || row.finding_id || row.rule_id || Math.random().toString()))}
                onChange={e => handleSelectAll(e.target.checked)}
                className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                aria-label="Select all rows"
              />
            </th>
            {columns.map(col => (
              <th
                key={col.key}
                className={`px-4 py-3 text-left text-xs font-semibold text-dark-muted uppercase tracking-wider bg-dark-card/50 border-b border-dark-border cursor-pointer select-none transition-colors hover:bg-dark-card ${col.align === 'right' ? 'text-right' : col.align === 'center' ? 'text-center' : ''}`}
                style={{ width: col.width, minWidth: col.minWidth }}
                onClick={() => col.key !== 'actions' && onSort?.(col.key)}
              >
                <div className="flex items-center gap-1">
                  <span>{col.header}</span>
                  {onSort && (
                    <span className="flex flex-col">
                      <ChevronUp className={`w-3 h-3 ${sortConfig?.key === col.key && sortConfig?.direction === 'asc' ? 'text-primary-400' : 'text-dark-border'}`} />
                      <ChevronDown className={`w-3 h-3 ${sortConfig?.key === col.key && sortConfig?.direction === 'desc' ? 'text-primary-400' : 'text-dark-border'}`} />
                    </span>
                  )}
                </div>
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-dark-border/50">
          {data.length === 0 ? (
            <tr>
              <td colSpan={columns.length + 1} className="px-4 py-12 text-center text-dark-muted">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            data.map((row, rowIndex) => {
              const rowKey = row.id || row.finding_id || row.rule_id || `${rowIndex}`;
              const isRowSelected = selectedRows.has(rowKey);
              
              return (
                <tr
                  key={rowKey}
                  className={`transition-colors duration-150 hover:bg-dark-card/50 ${selectedRows.has(getRowKey(row)) ? 'bg-primary-500/10' : ''}`}
                  onClick={() => handleRowClick(row, !selectedRows.has(getRowKey(row)))}
                >
                  <td className="px-4 py-3">
                    <input
                      type="checkbox"
                      checked={selectedRows.has(getRowKey(row))}
                      onChange={e => handleRowClick(row, e.target.checked)}
                      className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      aria-label="Select row"
                    />
                  </td>
                  {columns.map(col => (
                    <td
                      key={col.key}
                      className={`px-4 py-3 ${col.align === 'right' ? 'text-right' : col.align === 'center' ? 'text-center' : ''}`}
                      style={{ width: col.width, minWidth: col.minWidth }}
                    >
                      {renderCell
                        ? renderCell({ key: col.key, header: col.header }, row, rowIndex)
                        : col.render
                        ? col.render(row[col.key], row, rowIndex)
                        : col.key === 'severity'
                        ? (
                          <span className={`badge ${formatSeverity(row.severity).toLowerCase()}`}>
                            {formatSeverity(row.severity)}
                          </span>
                        )
                        : col.key === 'status'
                        ? (
                          <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                            {row.status.replace('_', ' ')}
                          </span>
                        )
                        : col.key === 'line_number'
                        ? <span className="text-right text-dark-muted">{row.line_number}</span>
                        : col.key === 'first_seen_at'
                        ? <span className="text-right text-dark-muted">{formatRelativeTime(row.first_seen_at)}</span>
                        : col.key === 'actions'
                        ? (
                          <div className="flex items-center justify-end gap-1">
                            <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="View">
                              <Eye className="w-4 h-4 text-dark-muted" />
                            </button>
                            <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="Edit">
                              <svg className="w-4 h-4 text-dark-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" /></svg>
                            </button>
                            <div className="relative">
                              <button className="p-1.5 rounded hover:bg-dark-border transition-colors" title="More">
                                <MoreVertical className="w-4 h-4 text-dark-muted" />
                              </button>
                              <div className="dropdown">
                                <button className="dropdown-item" onClick={() => handleBulkAction('triage')}>Triage</button>
                                <button className="dropdown-item" onClick={() => handleBulkAction('investigate')}>Investigate</button>
                                <button className="dropdown-item" onClick={() => handleBulkAction('remediate')}>Remediate</button>
                                <button className="dropdown-item" onClick={() => handleBulkAction('false_positive')}>False Positive</button>
                                <button className="dropdown-item" onClick={() => handleBulkAction('risk_accepted')}>Risk Accepted</button>
                                <div className="dropdown-divider" />
                                <button className="dropdown-item text-red-400" onClick={() => handleBulkAction('delete')}>Delete</button>
                              </div>
                            </div>
                          </div>
                        )
                        : (row[col.key] ?? '-')
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
        </table>
      </div>
    );
  }
}

export function LoadingFindingsTable({ columns = 9, rows = 5 }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead>
          <tr>
            {Array.from({ length: columns + 1 }).map((_, i) => (
              <th key={i} className="px-4 py-3">
                <div className="skeleton h-4 w-3/4" />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Array.from({ length: rows }).map((_, i) => (
            <tr key={i}>
              {Array.from({ length: columns + 1 }).map((_, j) => (
                <td key={j} className="px-4 py-4">
                  <div className="skeleton h-4 w-3/4" />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const STATUS_COLORS: Record<string, string> = {
  new: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  triaged: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
  investigating: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  remediated: 'bg-green-500/20 text-green-400 border-green-500/30',
  false_positive: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  risk_accepted: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
};

export default FindingsTable;