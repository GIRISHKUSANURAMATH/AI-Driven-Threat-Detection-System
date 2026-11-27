import { api } from '../api/endpoints'
import type { ModelDetail } from '../api/types'
import { Card, EmptyState, ErrorState, KeyValue, Notice, PageHeader, Spinner, Stat, Tag } from '../components/ui'
import { cx } from '../components/ui'
import { formatDateTime, formatNumber, formatPercent, formatScore } from '../lib/format'
import { useApi } from '../lib/useApi'

function Confusion({ matrix }: { matrix: NonNullable<NonNullable<ModelDetail['evaluation']>['test_confusion_matrix']> }) {
  const { labels, rows_true_cols_predicted: rows } = matrix
  return (
    <div className="table-wrap">
      <table className="text-xs">
        <caption className="mb-2 text-left text-xs text-slate-400">Rows: true category · columns: predicted (test partition counts)</caption>
        <thead>
          <tr><th scope="col">true \ predicted</th>{labels.map((l) => <th key={l} scope="col" className="text-right">{l}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, i) => {
            const total = row.reduce((a, b) => a + b, 0) || 1
            return (
              <tr key={labels[i]}>
                <th scope="row" className="whitespace-nowrap text-slate-300">{labels[i]}</th>
                {row.map((value, j) => {
                  const share = value / total
                  return (
                    <td key={j} className={cx('text-right tabular-nums',
                      i === j ? 'font-semibold text-emerald-200' : share >= 0.2 ? 'text-red-300' : share >= 0.05 ? 'text-amber-200' : 'text-slate-400')}
                      title={`${formatPercent(share)} of true ${labels[i]}`}>
                      {formatNumber(value)}
                    </td>
                  )
                })}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function Evaluation({ detail }: { detail: ModelDetail }) {
  const ev = detail.evaluation
  if (!ev) return <Notice tone="warn">No evaluation report is available for this model.</Notice>
  const b = ev.test_binary_at_threshold
  const categories = Object.entries(ev.test_categories)
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Binary recall" value={formatPercent(b.recall, 2)} hint="attacks detected" />
        <Stat label="False-positive rate" value={formatPercent(b.false_positive_rate, 2)} tone={(b.false_positive_rate ?? 0) > 0.05 ? 'danger' : 'ok'} hint="normal flows flagged" />
        <Stat label="Binary F1" value={formatPercent(b.f1, 2)} />
        <Stat label="ROC-AUC" value={b.roc_auc === null || b.roc_auc === undefined ? '—' : b.roc_auc.toFixed(4)} />
        <Stat label="10-class macro-F1" value={formatPercent(ev.test_macro_f1, 2)} />
        <Stat label="10-class accuracy" value={formatPercent(ev.test_accuracy, 2)} />
      </div>
      <p className="mt-2 text-xs text-slate-400">
        Source: {ev.source} Binary metrics at threshold {formatScore(b.threshold)}.
      </p>
      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Card title="Per-category test metrics">
          {categories.length === 0 ? <EmptyState title="Not in the report" /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Category</th><th className="text-right">Precision</th><th className="text-right">Recall</th><th className="text-right">F1</th><th className="text-right">Support</th><th>Reliability</th></tr></thead>
                <tbody>
                  {categories.map(([name, m]) => (
                    <tr key={name}>
                      <td>{name}</td>
                      <td className="text-right tabular-nums">{formatPercent(m.precision)}</td>
                      <td className="text-right tabular-nums">{formatPercent(m.recall)}</td>
                      <td className="text-right tabular-nums">{formatPercent(m.f1)}</td>
                      <td className="text-right tabular-nums">{formatNumber(m.support)}</td>
                      <td>{ev.categories[name]?.reliability === 'low' ? <Tag title={ev.reliability_rule}>low</Tag> : (ev.categories[name]?.reliability ?? '—')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-2 text-xs text-slate-400">Reliability rule: {ev.reliability_rule}</p>
        </Card>
        <Card title="Confusion matrix">
          {ev.test_confusion_matrix ? <Confusion matrix={ev.test_confusion_matrix} /> : <EmptyState title="Not in the report" />}
        </Card>
      </div>
    </>
  )
}

export function ModelPage() {
  const list = useApi(api.models, 'models')
  const version = list.data?.active_version ?? null
  const detail = useApi(() => (version ? api.model(version) : Promise.resolve(null)), `model-${version}`)

  if (list.loading && !list.data) return <Spinner />
  if (list.error && !list.data) return <ErrorState error={list.error} onRetry={list.reload} />
  if (!list.data) return null
  const d = detail.data
  const fpr = d?.evaluation?.test_binary_at_threshold.false_positive_rate ?? null
  return (
    <>
      <PageHeader title="Model & evaluation" subtitle="The model that scores uploads, and how it was measured." />
      <div className="mb-4">
        <Notice tone="warn">
          A provisional research model{d?.summary.data_source ? ` (data source: ${d.summary.data_source})` : ''}, not
          production-validated. The metrics below are offline measurements on the test partition of its training data,
          not performance on your network, and it only knows the attack categories it was trained on.
          {fpr !== null && fpr > 0.05 && ` At its threshold it flags ${formatPercent(fpr, 1)} of normal test flows as attacks.`}
          {' '}Treat every alert as a lead for an analyst, not a confirmed incident.
        </Notice>
      </div>
      {list.data.model.status !== 'ready' && (
        <div className="mb-4"><Notice tone="error">Detection is unavailable: {list.data.model.message ?? list.data.model.problem ?? list.data.model.status}</Notice></div>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Active model">
          {!version && <EmptyState title="No active model" />}
          {detail.error && <ErrorState error={detail.error} onRetry={detail.reload} />}
          {d && (
            <KeyValue items={[
              ['Version', <span key="v" className="font-mono text-xs">{d.summary.version}</span>],
              ['Algorithm', d.summary.selected_model ?? '—'],
              ['Data source', d.summary.data_source ?? '—'],
              ['Trained', d.summary.created_at_utc ? formatDateTime(d.summary.created_at_utc) : '—'],
              ['Attack threshold', formatScore(d.details.attack_threshold)],
              ['Anomaly percentile', String(d.details.anomaly_threshold_percentile ?? '—')],
              ['Input features', String(d.details.input_features.length)],
              ['Training rows', formatNumber(d.details.training_rows.train_fit_rows)],
              ['Test rows', formatNumber(d.details.training_rows.test_rows)],
              ['Loaded and verified', d.summary.is_loaded ? 'yes' : 'no'],
            ]} />
          )}
        </Card>
        <Card title="Model versions">
          <ul className="space-y-2 text-sm">
            {list.data.items.map((m) => (
              <li key={m.version} className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-xs">{m.version}</span>
                <span className="flex gap-2">
                  {m.is_active && <Tag>active</Tag>}
                  <span className="text-slate-400">macro-F1 {formatPercent(m.test_macro_f1)}</span>
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-slate-400">The active model changes only through the documented evaluation gate (docs/ML_EVALUATION.md).</p>
        </Card>
      </div>
      <div className="mt-4">{d && <Evaluation detail={d} />}</div>
    </>
  )
}
