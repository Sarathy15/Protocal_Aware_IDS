import React, { useEffect, useState } from 'react';
import DashboardLayout from './layouts/DashboardLayout';
import { api } from './services/api';
import { useEventWebSocket } from './hooks/useWebSocket';
import OverviewPage from './pages/OverviewPage';
import LiveMonitoringPage from './pages/LiveMonitoringPage';
import ThreatDetectionPage from './pages/ThreatDetectionPage';
import ThreatIntelPage from './pages/ThreatIntelPage';
import ExplainableAIPage from './pages/ExplainableAIPage';
import ProtocolValidationPage from './pages/ProtocolValidationPage';
import AttributionVerificationPage from './pages/AttributionVerificationPage';
import ReliabilityPage from './pages/ReliabilityPage';
import HistoryPage from './pages/HistoryPage';
import ReportsPage from './pages/ReportsPage';
import ConfigPage from './pages/ConfigPage';

export default function App() {
  const [activePage, setActivePage] = useState('overview');
  const [liveTick, setLiveTick] = useState(0);
  const [health, setHealth] = useState({ monitoring_active: false, model_loaded: false });

  useEffect(() => {
    api.health().then(setHealth).catch(() => {});
  }, [liveTick]);

  const wsConnected = useEventWebSocket((msg) => {
    if (msg?.type === 'network_events' || msg?.type === 'monitoring_status') {
      setLiveTick((t) => t + 1);
    }
  });

  const renderPage = () => {
    switch (activePage) {
      case 'overview':
        return <OverviewPage onNavigate={setActivePage} liveTick={liveTick} />;
      case 'live':
        return <LiveMonitoringPage liveTick={liveTick} />;
      case 'detection':
        return <ThreatDetectionPage />;
      case 'intel':
        return <ThreatIntelPage />;
      case 'xai':
        return <ExplainableAIPage />;
      case 'constraints':
        return <ProtocolValidationPage />;
      case 'verification':
        return <AttributionVerificationPage />;
      case 'reliability':
        return <ReliabilityPage />;
      case 'history':
        return <HistoryPage />;
      case 'reports':
        return <ReportsPage />;
      case 'config':
        return <ConfigPage />;
      default:
        return <OverviewPage onNavigate={setActivePage} liveTick={liveTick} />;
    }
  };

  return (
    <DashboardLayout
      activePage={activePage}
      onNavigate={setActivePage}
      wsConnected={wsConnected}
      monitoringActive={health.monitoring_active}
      modelLoaded={health.model_loaded}
    >
      {renderPage()}
    </DashboardLayout>
  );
}

