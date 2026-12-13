import { useEffect, useState } from "react";
import { WideSkeleton } from "@/components/loading";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DatabaseIcon, FileTextIcon, HardDriveIcon, NetworkIcon, TerminalIcon } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis, ResponsiveContainer } from "recharts";
import { useNavigate } from "react-router";
import { ChartContainer, ChartTooltip, type ChartConfig } from "@/components/ui/chart";
import * as apitypes from "@/lib/api/types";
import { getData } from "./data";

const chartConfig = {
  count: { label: "Results" },
} satisfies ChartConfig;

// one color per class of status code
const statusClasses = [
  { min: 200, max: 299, label: "2xx success", color: "hsl(142 70% 45%)" },
  { min: 300, max: 399, label: "3xx redirect", color: "hsl(217 91% 60%)" },
  { min: 400, max: 499, label: "4xx client error", color: "hsl(38 92% 50%)" },
  { min: 500, max: 599, label: "5xx server error", color: "hsl(0 84% 60%)" },
];
const otherClass = { label: "other", color: "hsl(240 5% 55%)" };
const statusClass = (code: number) => statusClasses.find(c => code >= c.min && code <= c.max) ?? otherClass;

const StatusTooltip = ({ active, payload }: { active?: boolean; payload?: { payload: { code: number; count: number } }[] }) => {
  if (!active || !payload?.length) return null;
  const { code, count } = payload[0].payload;
  const cls = statusClass(code);
  return (
    <div className="rounded-lg border bg-background px-3 py-2 text-xs shadow-xl">
      <div className="flex items-center gap-2 font-medium">
        <span className="h-2.5 w-2.5 rounded-sm" style={{ background: cls.color }} />
        HTTP {code}
      </div>
      <div className="text-muted-foreground">{count.toLocaleString()} result{count === 1 ? "" : "s"} · {cls.label}</div>
      <div className="text-muted-foreground">Click to open them in the gallery</div>
    </div>
  );
};

const StatCard = ({ title, value, icon: Icon }: { title: string; value: number | string; icon: React.ElementType; }) => (
  <Card className="overflow-hidden transition-all hover:shadow-lg">
    <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
      <CardTitle className="text-sm font-medium">{title}</CardTitle>
      <Icon className="h-4 w-4 text-muted-foreground" />
    </CardHeader>
    <CardContent>
      <div className="text-2xl font-bold">{value}</div>
    </CardContent>
  </Card>
);

export default function DashboardPage() {
  const [stats, setStats] = useState<apitypes.statistics>();
  const [loading, setLoading] = useState<boolean>(true);
  const navigate = useNavigate();

  useEffect(() => {
    getData(setLoading, setStats);
  }, []);

  if (loading) return <WideSkeleton />;

  return (
    <div className="space-y-8">
      <h1 className="text-3xl font-bold tracking-tight">Dashboard</h1>
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        <StatCard
          title="Database Size"
          value={`${stats ? (stats.dbsize / (1024 * 1024)).toFixed(1) : 0} MB`}
          icon={DatabaseIcon}
        />
        <StatCard
          title="Total Results"
          value={stats ? stats.results : 0}
          icon={FileTextIcon}
        />
        <StatCard
          title="Headers"
          value={stats ? stats.headers : 0}
          icon={HardDriveIcon}
        />
        <StatCard
          title="Network Logs"
          value={stats ? stats.networklogs : 0}
          icon={NetworkIcon}
        />
        <StatCard
          title="Console Logs"
          value={stats ? stats.consolelogs : 0}
          icon={TerminalIcon}
        />
      </div>
      <Card>
        <CardHeader>
          <CardTitle>HTTP Status Code Distribution</CardTitle>
        </CardHeader>
        <CardContent>
          <ChartContainer config={chartConfig} className="aspect-auto h-[350px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.response_code_stats ?? []}>
                <CartesianGrid strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="code"
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  tickLine={false}
                  axisLine={false}
                  allowDecimals={false}
                  tickFormatter={(value: number) => value.toLocaleString()}
                />
                <ChartTooltip cursor={{ fill: "hsl(var(--muted))", opacity: 0.4 }} content={<StatusTooltip />} />
                <Bar
                  dataKey="count"
                  radius={[4, 4, 0, 0]}
                  className="cursor-pointer"
                  onClick={(entry: { payload?: { code: number } }) => entry?.payload && navigate(`/gallery?status=${entry.payload.code}`)}
                >
                  {(stats?.response_code_stats ?? []).map(s => (
                    <Cell key={s.code} fill={statusClass(s.code).color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </ChartContainer>
          <div className="mt-4 flex flex-wrap justify-center gap-4 text-xs text-muted-foreground">
            {[...statusClasses, otherClass]
              .filter(c => (stats?.response_code_stats ?? []).some(s => statusClass(s.code) === c))
              .map(c => (
                <div key={c.label} className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm" style={{ background: c.color }} />
                  {c.label}
                </div>
              ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
