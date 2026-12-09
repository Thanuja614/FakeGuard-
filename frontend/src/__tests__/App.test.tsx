import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { vi } from 'vitest';
import App from '../App';

describe('FakeGuard Dashboard Navigation & Telemetry', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, 'fetch').mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/admin/analytics')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              totals: {
                jobs_analyzed: 14,
                fraudulent: 5,
                suspicious: 3,
                genuine: 6,
                documents_verified: 4,
                community_reports: 2,
              },
              module_breakdown: [{ module: 'job_offer_detection', total: 14, flagged: 8 }],
              top_fraud_patterns: [],
              recent_detections: [],
            }),
            { status: 200 }
          )
        );
      }
      if (url.includes('/admin/health')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: 'healthy',
              service: 'FakeGuard',
              version: '1.0.0',
              database_connected: true,
              task_worker_mode: 'local_executor',
              active_ml_models: 1,
            }),
            { status: 200 }
          )
        );
      }
      return Promise.resolve(new Response(JSON.stringify([]), { status: 200 }));
    });
  });

  it('renders platform KPIs and switches across security modules', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText('14')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText('Job Offer Analyzer'));
    expect(screen.getByText(/Multi-Layer Job & Internship Risk Analyzer/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText('Recruiter & Comms Shield'));
    expect(screen.getByText(/Recruiter & Company Impersonation Check/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText('ML Engine & Datasets'));
    expect(screen.getByText(/ML & NLP Model Benchmark Comparison/i)).toBeInTheDocument();
  });
});
