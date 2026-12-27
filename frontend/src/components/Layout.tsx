import { ReactNode } from 'react';
import { Outlet } from 'react-router-dom';
import { Header } from './Header';
import { Sidebar } from './Sidebar';

interface LayoutProps {
  children?: ReactNode;
}

export function Layout({ children }: LayoutProps) {
  return (
    <div className="flex h-screen bg-dark-bg overflow-hidden">
      <Sidebar />
      <div className="flex-1 flex flex-col overflow-hidden ml-16 lg:ml-64">
        <Header />
        <main className="flex-1 overflow-y-auto p-4 lg:p-6 pt-12">
          {children || <Outlet />}
        </main>
      </div>
    </div>
  );
}