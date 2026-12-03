import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { ErrorBoundary } from '../components/ErrorBoundary.js';
import '../styles/tokens.css';
import { PopupApp } from './PopupApp.js';

const rootElement = document.getElementById('root');
if (rootElement !== null) {
  createRoot(rootElement).render(
    <StrictMode>
      <ErrorBoundary surfaceName="Popup Triage">
        <PopupApp />
      </ErrorBoundary>
    </StrictMode>,
  );
}
