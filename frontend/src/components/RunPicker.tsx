import { Link } from "react-router-dom";
import { Empty, Loading, Problem, Select } from "./ui";
import type { useRunChoice } from "../lib/hooks";

type Choice = ReturnType<typeof useRunChoice>;
export const RunSelect = ({ c }: { c: Choice }) => c.run ? <Select label="Detection run" value={c.run.id} onChange={c.choose} options={c.done.map((r) => [r.id, `Run ${r.id}: ${r.model_name}, ${r.dataset_name}`])} /> : null;
export function RunGate({ c, children }: { c: Choice; children: React.ReactNode }) {
  if (c.runs.isPending) return <Loading what="detection runs" />;
  if (c.runs.isError) return <Problem error={c.runs.error} />;
  if (!c.run) return <Empty>No detection run has finished yet. <Link className="text-accent underline" to="/detections">Run detection on a dataset</Link> to see results here.</Empty>;
  return <>{children}</>;
}
