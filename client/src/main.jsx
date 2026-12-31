import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './styles.css';

class AppErrorBoundary extends React.Component {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error, info) {
    if (import.meta.env.DEV) console.error('School app rendering failed:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <main className="app-error" role="alert" dir="rtl">
          <h1>حدث خطأ مؤقت</h1>
          <p>تعذر عرض الصفحة الآن. أعد المحاولة بعد قليل.</p>
          <button type="button" onClick={() => window.location.reload()}>إعادة المحاولة</button>
        </main>
      );
    }

    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <AppErrorBoundary>
      <App />
    </AppErrorBoundary>
  </React.StrictMode>
);
