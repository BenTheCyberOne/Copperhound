/** Posture grade, the same rule as the report's (crates/analysis/src/report.rs `grade`). */
export function postureGrade(exposurePercent: number, critical: number, high: number): { letter: string; why: string } {
  if (exposurePercent >= 50 || critical >= 3)
    return { letter: "F", why: "half or more of all principals can reach Tier Zero, or three or more critical findings are open" };
  if (exposurePercent >= 20 || critical > 0)
    return { letter: "D", why: "a fifth or more of principals can reach Tier Zero, or a critical finding is open" };
  if (exposurePercent >= 5 || high > 0) return { letter: "C", why: "more than 5% of principals can reach Tier Zero, or a high finding is open" };
  if (exposurePercent > 0) return { letter: "B", why: "a small number of principals can reach Tier Zero" };
  return { letter: "A", why: "no principal outside Tier Zero has an attack path to it" };
}
