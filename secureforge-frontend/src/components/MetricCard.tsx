import { LucideIcon } from "lucide-react";

interface MetricCardProps {
  title: string;
  value: string | number;
  icon: LucideIcon;
  subtitle?: string;
  trend?: string;
  color?: "purple" | "red" | "green" | "amber";
}

const TREND_BADGES: Record<string, { label: string; cls: string }> = {
  healthy: { label: "Healthy", cls: "text-emerald-400" },
  warning: { label: "Elevated", cls: "text-amber-400" },
  critical: { label: "Critical", cls: "text-rose-400" },
};

export default function MetricCard({
  title,
  value,
  icon: Icon,
  subtitle,
  trend,
  color = "purple",
}: MetricCardProps) {
  const colors = {
    purple:
      "from-purple-500/20 to-purple-700/5 border-purple-500/20",
    red:
      "from-red-500/20 to-red-700/5 border-red-500/20",
    green:
      "from-green-500/20 to-green-700/5 border-green-500/20",
    amber:
      "from-amber-500/20 to-amber-700/5 border-amber-500/20",
  };

  const valueSizeClass =
    typeof value === "string" && value.length > 7
      ? "text-2xl xl:text-3xl"
      : "text-4xl xl:text-5xl";

  const trendBadge = trend ? TREND_BADGES[trend.toLowerCase()] : undefined;

  return (
    <div
      className={`
        metric-glow
        rounded-3xl
        border
        bg-gradient-to-br
        ${colors[color]}
        backdrop-blur-xl
        p-6
        transition-all
        duration-300
      `}
    >
      <div className="flex items-center justify-between">
        <p className="text-xs uppercase tracking-[0.25em] text-white/40">
          {title}
        </p>

        <Icon className="w-5 h-5 text-white/50" />
      </div>

      <h3 className={`mt-4 ${valueSizeClass} font-bold text-white break-words`}>
        {value}
      </h3>

      {subtitle && (
        <p className="mt-1 text-xs text-white/50">
          {subtitle}
        </p>
      )}

      {trend && (
        <p className={`mt-2 text-xs font-medium ${trendBadge ? trendBadge.cls : "text-white/50"}`}>
          {trendBadge ? trendBadge.label : trend}
        </p>
      )}
    </div>
  );
}
