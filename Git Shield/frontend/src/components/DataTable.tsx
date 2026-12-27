import type { ReactNode } from 'react';
import { ChevronUp, ChevronDown } from 'lucide-react';

export interface Column<T> {
  key: string;
  header: string;
  width?: string;
  minWidth?: string;
  align?: 'left' | 'center' | 'right';
  render?: (value: any, row: T, index: number) => ReactNode;
}

interface DataTableProps<T> {
  columns: Column<T>[];
  data: T[];
  sortConfig?: { key: string; direction: 'asc' | 'desc' };
  onSort?: (key: string) => void;
  selectedRows?: Set<string>;
  onRowSelect?: (id: string, selected: boolean) => void;
  onSelectAll?: (selected: boolean) => void;
  renderCell?: (column: Column<T>, row: T, index: number) => ReactNode;
  emptyMessage?: string;
  loading?: boolean;
  rowKey?: keyof T | ((row: T) => string);
}

export function DataTable<T extends Record<string, any>>({
  columns,
  data,
  sortConfig,
  onSort,
  selectedRows = new Set(),
  onRowSelect,
  onSelectAll,
  renderCell,
  emptyMessage = 'No data available',
  loading = false,
  rowKey = 'id',
}: DataTableProps<T>) {
  const getRowKey = (row: T) => {
    if (typeof rowKey === 'function') return rowKey(row);
    return String(row[rowKey] ?? row.id ?? row.finding_id ?? row.scan_uuid);
  };

  const sortedData = sortConfig
    ? [...data].sort((a, b) => {
        const aVal = a[sortConfig.key];
        const bVal = b[sortConfig.key];
        if (aVal === bVal) return 0;
        if (aVal === null || aVal === undefined) return 1;
        if (bVal === null || bVal === undefined) return -1;
        return (aVal < bVal ? -1 : 1) * (sortConfig.direction === 'asc' ? 1 : -1);
      })
    : data;

  const allSelected = data.length > 0 && data.every((row) => selectedRows.has(getRowKey(row)));

  if (loading) {
    return (
      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              {columns.map((col) => (
                <th key={col.key}>{col.header}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {[1, 2, 3, 4, 5].map((i) => (
              <tr key={i} className="animate-pulse">
                {columns.map((col) => (
                  <td key={col.key}>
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

  return (
    <div className="table-container">
      <table className="table">
        <thead>
          <tr>
            {(onRowSelect || onSelectAll) && (
              <th className="w-12">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={(e) => onSelectAll?.(e.target.checked)}
                  className="w-4 h-4 rounded border-dark-border bg-dark-card text-primary-600"
                  aria-label="Select all rows"
                />
              </th>
            )}
            {columns.map((col) => (
              <th
                key={col.key}
                style={{ width: col.width, minWidth: col.minWidth }}
                className={`${col.align === 'right' ? 'text-right' : col.align === 'center' ? 'text-center' : ''} ${
                  onSort && col.key !== 'actions' ? 'cursor-pointer select-none hover:text-dark-text' : ''
                }`}
                onClick={() => onSort && col.key !== 'actions' && onSort(col.key)}
              >
                <span className="inline-flex items-center gap-1">
                  {col.header}
                  {onSort && sortConfig?.key === col.key && (
                    sortConfig.direction === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />
                  )}
                </span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sortedData.length === 0 ? (
            <tr>
              <td colSpan={columns.length + (onRowSelect || onSelectAll ? 1 : 0)} className="px-4 py-12 text-center text-dark-muted">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            sortedData.map((row, rowIndex) => {
              const key = getRowKey(row);
              const isSelected = selectedRows.has(key);
              return (
                <tr
                  key={key}
                  className={isSelected ? 'bg-primary-500/10' : ''}
                  onClick={() => onRowSelect?.(key, !isSelected)}
                >
                  {(onRowSelect || onSelectAll) && (
                    <td onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={(e) => onRowSelect?.(key, e.target.checked)}
                        className="w-4 h-4 rounded border-dark-border bg-dark-card text-primary-600"
                        aria-label="Select row"
                      />
                    </td>
                  )}
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      style={{ width: col.width, minWidth: col.minWidth }}
                      className={col.align === 'right' ? 'text-right' : col.align === 'center' ? 'text-center' : ''}
                    >
                      {renderCell
                        ? renderCell(col, row, rowIndex)
                        : col.render
                        ? col.render(row[col.key], row, rowIndex)
                        : row[col.key] ?? '-'}
                    </td>
                  ))}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}

export default DataTable;
