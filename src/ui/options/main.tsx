import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '../styles/tokens.css';
import { ErrorBoundary } from '../components/ErrorBoundary.js';
import { OptionsApp } from './OptionsApp.js';

const rootEl = document.getElementById('root');
if (rootEl !== null) {
  createRoot(rootEl).render(
    <StrictMode>
      <ErrorBoundary surfaceName="Options Studio">
        <OptionsApp />
      </ErrorBoundary>
    </StrictMode>,
  );
}
