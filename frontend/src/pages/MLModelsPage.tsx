import { useEffect, useState } from 'react';
import { Bar, BarChart, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiClient } from '../api/client';
import type { MLModelMetrics, UserProfile } from '../types';

export function MLModelsPage({ user }: { user: UserProfile | null }) {
  const [models, setModels] = useState<MLModelMetrics[]>([]);
  const [datasets, setDatasets] = useState<Array<Record<string, unknown>>>([]);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadML = async () => {
    try {
      const [m, d] = await Promise.all([apiClient.listModels(), apiClient.listDatasets()]);
      setModels(m);
      setDatasets(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load ML registry');
    }
  };

  useEffect(() => {
    loadML();
  }, []);

  const handleRetrain = async () => {
    setError(null);
    setTraining(true);
    try {
      await apiClient.trainModels();
      await loadML();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Training requires Admin or Analyst role');
    } finally {
      setTraining(false);
    }
  };

  const handleActivate = async (id: number) => {
    try {
      await apiClient.activateModel(id);
      await loadML();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Activation requires Admin or Analyst role');
    }
  };

  const chartData = models.slice(0, 7).map((m) => ({
    name: m.model_name.replace('_', ' '),
    accuracy: Number((m.accuracy * 100).toFixed(1)),
    precision: Number((m.precision * 100).toFixed(1)),
    recall: Number((m.recall * 100).toFixed(1)),
    f1: Number((m.f1_score * 100).toFixed(1)),
  }));

  const canManage = user?.role === 'admin' || user?.role === 'analyst';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {error && <div className="alert-banner alert-error">{error}</div>}
      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">ML &amp; NLP Model Benchmark Comparison</h2>
          <button className="btn btn-primary" disabled={!canManage || training} onClick={handleRetrain}>
            {training ? 'Training 7 Models...' : canManage ? 'Retrain All Models' : 'Admin/Analyst Only'}
          </button>
        </div>
        {chartData.length > 0 && (
          <div style={{ width: '100%', height: 270 }}>
            <ResponsiveContainer>
              <BarChart data={chartData}>
                <XAxis dataKey="name" stroke="#98a6ba" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#98a6ba" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111927', borderColor: '#2d3e58', color: '#e6edf6' }}
                />
                <Legend />
                <Bar dataKey="accuracy" name="Accuracy %" fill="#3b82f6" />
                <Bar dataKey="precision" name="Precision %" fill="#10b981" />
                <Bar dataKey="recall" name="Recall %" fill="#f59e0b" />
                <Bar dataKey="f1" name="F1 %" fill="#8b5cf6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Versioned Model Registry &amp; Confusion Matrices</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Algorithm</th>
                <th>Version</th>
                <th>Accuracy</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1</th>
                <th>Confusion Matrix [[TN,FP],[FN,TP]]</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => (
                <tr key={m.id}>
                  <td>
                    {m.algorithm}{' '}
                    {m.is_active && <span className="badge badge-genuine">ACTIVE</span>}
                  </td>
                  <td className="mono">{m.version_tag}</td>
                  <td className="mono">{(m.accuracy * 100).toFixed(2)}%</td>
                  <td className="mono">{(m.precision * 100).toFixed(2)}%</td>
                  <td className="mono">{(m.recall * 100).toFixed(2)}%</td>
                  <td className="mono">{(m.f1_score * 100).toFixed(2)}%</td>
                  <td className="mono">{JSON.stringify(m.confusion_matrix)}</td>
                  <td>
                    <button
                      className="btn"
                      disabled={!canManage || m.is_active}
                      onClick={() => handleActivate(m.id)}
                    >
                      {m.is_active ? 'Active' : 'Activate'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2 className="panel-title">Registered Training Datasets</h2>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Dataset</th>
                <th>Rows</th>
                <th>Fraud Ratio</th>
                <th>Source Description</th>
              </tr>
            </thead>
            <tbody>
              {datasets.map((d) => (
                <tr key={String(d.id)}>
                  <td className="mono">{String(d.name)}</td>
                  <td className="mono">{String(d.row_count)}</td>
                  <td className="mono">{(Number(d.fraud_ratio) * 100).toFixed(1)}%</td>
                  <td>{String(d.source_description)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
