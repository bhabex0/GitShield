import type { ReactNode } from 'react';
import { DataTable } from './DataTable';
import type { Column } from './DataTable';

interface FindingsTableProps {
  columns: Column<any>[];
  data: any[];
  sortConfig?: { key: string; direction: 'asc' | 'desc' };
  onSort?: (key: string) => void;
  selectedRows?: Set<string>;
  onRowSelect?: (id: string, selected: boolean) => void;
  onSelectAll?: (selected: boolean) => void;
  renderCell?: (column: Column<any>, row: any, index: number) => ReactNode;
  emptyMessage?: string;
  loading?: boolean;
}

export function FindingsTable(props: FindingsTableProps) {
  const { renderCell, columns, ...rest } = props;
  return (
    <DataTable
      {...rest}
      columns={columns.map((col) => ({
        ...col,
        render: col.render || (renderCell ? (_value: any, row: any, index: number) => renderCell(col, row, index) : undefined),
      }))}
    />
  );
}

export default FindingsTable;
