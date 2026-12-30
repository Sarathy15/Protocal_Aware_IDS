import React, { useState } from 'react';
import {
  Activity,
  Brain,
  FileDown,
  FlaskConical,
  Gauge,
  Globe,
  History,
  LayoutDashboard,
  Menu,
  Radio,
  Scale,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { Badge } from '../components/UI';

const NAV_GROUPS = [
  {
    heading: 'Operations',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'live', label: 'Live Monitoring', icon: Radio },
      { id: 'detection', label: 'Threat Detection', icon: ShieldAlert },
      { id: 'intel', label: 'Threat Intelligence', icon: Globe },
    ],
  },
  {
    heading: 'Research & XAI',
    items: [
      { id: 'xai', label: 'Explainable AI', icon: Brain },
      { id: 'constraints', label: 'Protocol Validation', icon: Scale },
      { id: 'verification', label: 'Attribution Verification', icon: FlaskConical },
      { id: 'reliability', label: 'Reliability Assessment', icon: Gauge },
    ],
  },
  {
    heading: 'Governance',
    items: [
      { id: 'history', label: 'Historical Analysis', icon: History },
      { id: 'reports', label: 'Reports', icon: FileDown },
      { id: 'config', label: 'System Configuration', icon: Settings },
    ],
  },
];

export default function DashboardLayout({ activePage, onNavigate, wsConnected, monitoringActive, modelLoaded, children }) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleSelect = (id) => {
    onNavigate(id);
    setMobileOpen(false);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-white">
      <div className="flex items-center justify-between px-5 py-5 border-b border-slate-200">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500 to-indigo-600 text-white shadow-md shadow-sky-500/25">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <p className="text-sm font-bold tracking-tight text-slate-900">SentinelXAI</p>
            <p className="text-[11px] font-medium text-slate-500">Protocol-Aware IDS</p>
          </div>
        </div>
        <button
          onClick={() => setMobileOpen(false)}
          className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-6">
        {NAV_GROUPS.map((group) => (
          <div key={group.heading}>
            <p className="px-3 mb-2 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-400">
              {group.heading}
            </p>
            <div className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                      active
                        ? 'bg-sky-50 text-sky-800 border border-sky-200/90 shadow-sm font-semibold'
                        : 'text-slate-600 border border-transparent hover:bg-slate-100/80 hover:text-slate-900'
                    }`}
                  >
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-sky-600' : 'text-slate-400'}`} />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-200 bg-slate-50/70 p-4 space-y-2.5">
        <div className="flex items-center justify-between text-xs font-medium text-slate-600">
          <span>WebSocket</span>
          <Badge tone={wsConnected ? 'emerald' : 'slate'} dot>
            {wsConnected ? 'Live' : 'Offline'}
          </Badge>
        </div>
        <div className="flex items-center justify-between text-xs font-medium text-slate-600">
          <span>XGBoost Model</span>
          <Badge tone={modelLoaded ? 'cyan' : 'amber'} dot>
            {modelLoaded ? 'Loaded' : 'Missing'}
          </Badge>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#f1f5f9] text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 bg-white z-30 shadow-[2px_0_16px_rgba(15,23,42,0.03)]">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-slate-900/35 backdrop-blur-sm" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-72 max-w-[85vw] bg-white border-r border-slate-200 h-full shadow-2xl">
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col lg:pl-64 min-w-0">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200/90 bg-white/85 px-4 sm:px-6 lg:px-8 backdrop-blur-xl">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-xl border border-slate-200 bg-white p-2 text-slate-600 hover:text-slate-900 hover:bg-slate-50 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm text-slate-700 min-w-0">
              <Activity className="h-4 w-4 text-sky-600 shrink-0 hidden sm:block" />
              <span className="truncate font-semibold">Real-Time Explainable IDS &amp; Attribution Verification</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <Badge tone={monitoringActive ? 'emerald' : 'slate'} dot>
              {monitoringActive ? 'Monitoring Active' : 'Standby'}
            </Badge>
          </div>
        </header>

        <main className="flex-1 mx-auto w-full max-w-[1440px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8 space-y-6">
          {children}
        </main>
      </div>
    </div>
  );
}
