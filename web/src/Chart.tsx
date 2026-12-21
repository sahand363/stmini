import { useState } from "react";

// Tiny dependency-free bar chart with a labelled Y axis (bytes).
// Two series per day: "a" (accent) and "b" (green).

export type ChartPoint = { date: string; a: number; b: number };

const UNITS = ["B", "KB", "MB", "GB", "TB"];

// niceScale picks a round top value and step so the axis reads 0, 250 MB, 500 MB...
export function niceScale(max: number, ticks = 4): { top: number; step: number; unit: number } {
  if (!max || max <= 0) return { top: 1024 * 1024 * 4, step: 1024 * 1024, unit: 2 };
  let unit = 0;
  let v = max;
  while (v >= 1024 && unit < UNITS.length - 1) {
    v /= 1024;
    unit++;
  }
  const raw = v / ticks;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const norm = raw / mag;
  const nice = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10;
  const stepU = nice * mag;
  const topU = Math.ceil(v / stepU) * stepU;
  const f = Math.pow(1024, unit);
  return { top: topU * f, step: stepU * f, unit };
}

function axisLabel(n: number, unit: number): string {
  if (n === 0) return "0";
  const v = n / Math.pow(1024, unit);
  const s = Number.isInteger(v) ? String(v) : v.toFixed(v < 10 ? 1 : 0);
  return `${s} ${UNITS[unit]}`;
}

export function BarChart(props: {
  data: ChartPoint[];
  labelA: string;
  labelB: string;
  fmt: (n: number) => string;
  num: (s: string) => string;
  height?: number;
}) {
  const { data, labelA, labelB, fmt, num } = props;
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(0, ...data.map((d) => Math.max(d.a, d.b)));
  const { top, step, unit } = niceScale(max);
  const ticks: number[] = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(v);
  const dense = data.length > 14;
  const h = hover !== null ? data[hover] : null;

  return (
    <div className="stm-bc" dir="ltr">
      <div className="stm-bc-tip">
        {h ? (
          <>
            <b>{num(h.date)}</b>
            <span><i className="a" />{labelA} {num(fmt(h.a))}</span>
            <span><i className="b" />{labelB} {num(fmt(h.b))}</span>
          </>
        ) : (
          <>
            <span><i className="a" />{labelA}</span>
            <span><i className="b" />{labelB}</span>
          </>
        )}
      </div>
      <div className="stm-bc-body" style={{ height: props.height || 180 }}>
        <div className="stm-bc-axis">
          {ticks.map((v) => (
            <span key={v} style={{ bottom: `${(100 * v) / top}%` }}>
              {num(axisLabel(v, unit))}
            </span>
          ))}
        </div>
        <div className="stm-bc-plot" onMouseLeave={() => setHover(null)}>
          {ticks.map((v) => (
            <span key={"g" + v} className="stm-bc-grid" style={{ bottom: `${(100 * v) / top}%` }} />
          ))}
          {data.map((d, i) => (
            <div
              key={d.date}
              className={`stm-bc-col ${hover === i ? "hover" : ""}`}
              onMouseEnter={() => setHover(i)}
              onClick={() => setHover(i)}
            >
              <span className="a" style={{ height: `${(100 * d.a) / top}%` }} />
              <span className="b" style={{ height: `${(100 * d.b) / top}%` }} />
            </div>
          ))}
        </div>
      </div>
      <div className="stm-bc-dates">
        {data.map((d, i) => (
          <span key={d.date}>{!dense || i % 5 === 0 || i === data.length - 1 ? num(d.date.slice(5)) : ""}</span>
        ))}
      </div>
    </div>
  );
}
