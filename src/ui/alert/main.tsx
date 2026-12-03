import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { ErrorBoundary } from '../components/ErrorBoundary.js';
import '../styles/tokens.css';
import { AlertApp } from './AlertApp.js';

const rootElement = document.getElementById('root');
if (rootElement !== null) {
  createRoot(rootElement).render(
    <StrictMode>
      <ErrorBoundary surfaceName="Critical Alert Window">
        <AlertApp />
      </ErrorBoundary>
    </StrictMode>,
  );
}
