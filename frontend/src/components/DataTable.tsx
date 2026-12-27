import { ReactNode, useEffect, useMemo, useRef } from 'react';
import { ChevronUp, ChevronDown } from 'lucide-react';

interface Column<T> {
  key: keyof T | string;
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
  const sortedData = useMemo(() => {
    if (!sortConfig || !onSort) return data;
    return [...data].sort((a, b) => {
      const aVal = a[sortConfig.key];
      const bVal = b[sortConfig.key];
      if (aVal < bVal) return sortConfig.direction === 'asc' ? -1 : 1;
      if (aVal > bVal) return sortConfig.direction === 'asc' ? 1 : -1;
      return 0;
    });
  }, [data, sortConfig]);

  const getRowKey = (row: T) => {
    if (typeof rowKey === 'function') return rowKey(row);
    return String(row[rowKey as keyof T]);
  };

  const isSelected = (row: T) => selectedRows.has(getRowKey(row));
  const allSelected = data.length > 0 && data.every(row => selectedRows.has(getRowKey(row)));
  const someSelected = data.some(row => selectedRows.has(getRowKey(row)));

  // `indeterminate` is a DOM property, not an attribute: React cannot set it
  // declaratively, so it is applied through the element reference.  Passing it
  // as an attribute produced a React console error on every table render.
  const selectAllRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someSelected && !allSelected;
    }
  }, [someSelected, allSelected]);

  const handleSelectAll = (checked: boolean) => {
    onSelectAll?.(checked);
  };

  const handleRowClick = (row: T, checked: boolean) => {
    onRowSelect?.(getRowKey(row), checked);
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

  return (
    <div className="overflow-x-auto rounded-xl border border-dark-border">
      <table className="w-full">
        <thead>
          <tr>
            <th className="px-4 py-3 text-left text-xs font-semibold text-dark-muted uppercase tracking-wider bg-dark-card/50 border-b border-dark-border w-12">
              <input
                ref={selectAllRef}
                type="checkbox"
                checked={allSelected}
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
                onClick={() => col.key !== 'actions' && onSort?.(col.key as string)}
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
              const rowKey = getRowKey(row);
              const isRowSelected = selectedRows.has(rowKey);
              
              return (
                <tr
                  key={rowKey}
                  className={`transition-colors duration-150 hover:bg-dark-card/50 ${isRowSelected ? 'bg-primary-500/10' : ''}`}
                  onClick={() => handleRowClick(row, !isRowSelected)}
                >
                  <td className="px-4 py-3">
                    <input
                      type="checkbox"
                      checked={isRowSelected}
                      onChange={e => handleRowClick(row, e.target.checked)}
                      className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      aria-label="Select row"
                    />
                  </td>
                  {columns.map(col => {
                    return (
                      <td
                        key={col.key}
                        className={`px-4 py-3 ${col.align === 'right' ? 'text-right' : col.align === 'center' ? 'text-center' : ''}`}
                        style={{ width: col.width, minWidth: col.minWidth }}
                      >
                        {renderCell 
                          ? renderCell(col, row, rowIndex)
                          : col.render
                          ? col.render(row[col.key], row, rowIndex)
                          : (row[col.key] ?? '-')
                        }
                      </td>
                    );
                  })}
                </tr>
              );
            })
          )}
            </tbody>
        </table>
      </div>
    );
}

export function LoadingTable({ columns = 6, rows = 5 }) {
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

