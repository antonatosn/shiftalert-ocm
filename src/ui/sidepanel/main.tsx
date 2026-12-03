import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { ErrorBoundary } from '../components/ErrorBoundary.js';
import '../styles/tokens.css';
import { SidePanelApp } from './SidePanelApp.js';

const rootElement = document.getElementById('root');
if (rootElement !== null) {
  createRoot(rootElement).render(
    <StrictMode>
      <ErrorBoundary surfaceName="Incident Workspace">
        <SidePanelApp />
      </ErrorBoundary>
    </StrictMode>,
  );
}
