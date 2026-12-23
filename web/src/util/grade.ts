/** Posture grade, the same rule as the report's (crates/analysis/src/report.rs `grade_for`). */
export function postureGrade(tier0Nodes: number, exposurePercent: number, critical: number, high: number): { letter: string; why: string } {
  if (tier0Nodes === 0)
    return { letter: "-", why: "the data has no Tier Zero objects, so exposure cannot be measured: check that domains and groups were collected" };
  if (exposurePercent >= 50 || critical >= 3)
    return { letter: "F", why: "half or more of all principals can reach Tier Zero, or three or more critical findings are open" };
  if (exposurePercent >= 20 || critical > 0)
    return { letter: "D", why: "a fifth or more of principals can reach Tier Zero, or a critical finding is open" };
  if (exposurePercent >= 5 || high > 0) return { letter: "C", why: "more than 5% of principals can reach Tier Zero, or a high finding is open" };
  if (exposurePercent > 0) return { letter: "B", why: "a small number of principals can reach Tier Zero" };
  return { letter: "A", why: "no principal outside Tier Zero has an attack path to it" };
}
