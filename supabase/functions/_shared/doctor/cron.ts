// Estimate how often a pg_cron schedule fires. Handles standard 5-field cron
// expressions and pg_cron's "N seconds" interval syntax.

function expand(field: string, min: number, max: number): number {
  const seen = new Set<number>();
  for (const part of field.split(",")) {
    const [range, stepRaw] = part.split("/");
    const step = stepRaw ? Math.max(1, parseInt(stepRaw, 10) || 1) : 1;
    let lo = min;
    let hi = max;
    if (range !== "*") {
      const [a, b] = range.split("-");
      lo = parseInt(a, 10);
      hi = b !== undefined ? parseInt(b, 10) : (stepRaw ? max : lo);
    }
    if (Number.isNaN(lo) || Number.isNaN(hi)) continue;
    for (let v = lo; v <= hi; v += step) if (v >= min && v <= max) seen.add(v);
  }
  return seen.size;
}

export interface CronFrequency {
  perDayAvg: number; // average runs per day across a week/month
  perDayPeak: number; // runs on a day when it does run
}

export function cronFrequency(schedule: string): CronFrequency {
  const s = schedule.trim();
  const secs = s.match(/^(\d+)\s*seconds?$/i);
  if (secs) {
    const n = Math.max(1, parseInt(secs[1], 10));
    const d = Math.round(86400 / n);
    return { perDayAvg: d, perDayPeak: d };
  }
  const f = s.split(/\s+/);
  if (f.length !== 5) return { perDayAvg: 0, perDayPeak: 0 };
  const [mi, ho, dom, mon, dow] = f;
  const perDayPeak = expand(mi, 0, 59) * expand(ho, 0, 23);
  const domFrac = dom === "*" ? 1 : expand(dom, 1, 31) / 30.44;
  const dowFrac = dow === "*" ? 1 : expand(dow.replace(/7/g, "0"), 0, 6) / 7;
  let dayFrac: number;
  if (dom === "*" && dow === "*") dayFrac = 1;
  else if (dom === "*") dayFrac = dowFrac;
  else if (dow === "*") dayFrac = domFrac;
  else dayFrac = Math.min(1, domFrac + dowFrac); // cron ORs dom and dow
  const monFrac = mon === "*" ? 1 : expand(mon, 1, 12) / 12;
  return { perDayAvg: Math.round(perDayPeak * dayFrac * monFrac * 10) / 10, perDayPeak };
}
