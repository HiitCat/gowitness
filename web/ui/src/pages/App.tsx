import Navigation from "@/components/navigation";
import { ThemeProvider } from "@/components/theme-provider";
import { Toaster } from "@/components/ui/toaster";
import { toast } from "@/hooks/use-toast";
import { useEffect } from "react";
import { Outlet, useLocation, useSearchParams } from "react-router";

const App = () => {
  // back to the top on another tab, and on another page of a list
  const { pathname } = useLocation();
  const [searchParams] = useSearchParams();
  const page = searchParams.get("page");
  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [pathname, page]);

  // the server redirects here with ?done=signed-in after a login
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("done") !== "signed-in") return;
    toast({ description: "Signed in" });
    window.history.replaceState(null, "", window.location.pathname + window.location.hash);
  }, []);

  return (
    <ThemeProvider defaultTheme="dark" storageKey="ui-theme">
      <div className="flex min-h-screen w-full flex-col">
        <div className="z-50 sticky top-0 flex h-16 items-center gap-4 border-b bg-background px-4 md:px-6">
          <Navigation />
        </div>
        <main className="flex flex-1 flex-col gap-4 p-4 md:gap-8 md:p-8">
          <Outlet />
        </main>
        <footer className="flex justify-end p-4">
          <p className="text-sm text-muted-foreground">
            <a href="/swagger/index.html" className="underline">
              API Documentation
            </a>
            {" "}|
            Made with ♥ by <a href="https://github.com/leonjza" target="_blank" rel="noopener noreferrer" className="underline">@leonjza</a>
            {" "}| Forked by <a href="https://github.com/HiitCat/gowitness" target="_blank" rel="noopener noreferrer" className="underline">@HiitCat</a>
          </p>
        </footer>
      </div>
      <Toaster />
    </ThemeProvider>
  );
};

export default App;
