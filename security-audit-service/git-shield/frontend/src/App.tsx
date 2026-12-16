import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AlertProvider } from '@/context/AlertContext';
import { WebSocketProvider } from '@/context/WebSocketContext';
import { Layout } from '@/components/Layout';
import { Dashboard } from '@/pages/Dashboard';
import { Events } from '@/pages/Events';
import { Alerts } from '@/pages/Alerts';
import { Rules } from '@/pages/Rules';
import { Settings } from '@/pages/Settings';
import { EventDetail } from '@/pages/EventDetail';
import { AlertDetail } from '@/pages/AlertDetail';
import './styles/index.css';

function App() {
  return (
    <BrowserRouter>
      <AlertProvider>
        <WebSocketProvider>
          <Routes>
            <Route path="/" element={<Layout />}>
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="events" element={<Events />} />
              <Route path="events/:id" element={<EventDetail />} />
              <Route path="alerts" element={<Alerts />} />
              <Route path="alerts/:id" element={<AlertDetail />} />
              <Route path="rules" element={<Rules />} />
              <Route path="settings" element={<Settings />} />
            </Route>
          </Routes>
        </WebSocketProvider>
      </AlertProvider>
    </BrowserRouter>
  );
}

export default App;