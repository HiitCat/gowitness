// HTTP status code classes, with the colors used by the dashboard and the gallery

export interface statusClass {
  key: string;
  min: number;
  max: number;
  label: string;
  color: string;
}

export const statusClasses: statusClass[] = [
  { key: "2xx", min: 200, max: 299, label: "2xx success", color: "hsl(142 70% 45%)" },
  { key: "3xx", min: 300, max: 399, label: "3xx redirect", color: "hsl(217 91% 60%)" },
  { key: "4xx", min: 400, max: 499, label: "4xx client error", color: "hsl(38 92% 50%)" },
  { key: "5xx", min: 500, max: 599, label: "5xx server error", color: "hsl(0 84% 60%)" },
];

export const otherClass: statusClass = { key: "other", min: 0, max: 0, label: "other", color: "hsl(240 5% 55%)" };

export const statusClassOf = (code: number): statusClass =>
  statusClasses.find(c => code >= c.min && code <= c.max) ?? otherClass;
