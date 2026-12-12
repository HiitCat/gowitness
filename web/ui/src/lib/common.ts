import { toast } from "@/hooks/use-toast";
import * as apitypes from "@/lib/api/types";

// navigator.clipboard only exists over HTTPS and on localhost: fall back to a hidden textarea
const writeClipboard = (text: string): Promise<void> => {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  return new Promise((resolve, reject) => {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.cssText = "position:fixed;top:0;left:0;opacity:0";
    document.body.append(area);
    area.select();
    try {
      if (document.execCommand("copy")) resolve(); else reject(new Error("copy refused"));
    } catch (err) {
      reject(err);
    } finally {
      area.remove();
    }
  });
};

const copyToClipboard = (content: string, type: string) => {
  writeClipboard(content).then(() => {
    toast({
      description: `${type} copied to clipboard`,
    });
  }).catch((err) => {
    console.error('Failed to copy content: ', err);
    toast({
      title: "Error",
      description: "Failed to copy content",
      variant: "destructive",
    });
  });
};

const getIconUrl = (tech: string, wappalyzer: apitypes.wappalyzer | undefined): string | undefined => {
  if (!wappalyzer || !(tech in wappalyzer)) return undefined;

  return wappalyzer[tech];
};

const getStatusColor = (code: number) => {
  if (code >= 200 && code < 300) return "bg-green-500 text-white";
  if (code >= 400 && code < 500) return "bg-yellow-500 text-black";
  if (code >= 500) return "bg-red-500 text-white";
  return "bg-gray-500 text-white";
};

export { copyToClipboard, getIconUrl, getStatusColor };