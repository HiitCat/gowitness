import { useEffect, useMemo, useRef, useState } from "react";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { WideSkeleton } from "@/components/loading";
import { Link, useSearchParams } from "react-router";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ArrowUpDown, ChevronLeftIcon, ChevronRightIcon, XIcon } from "lucide-react";
import * as apitypes from "@/lib/api/types";
import { copyToClipboard, getStatusColor } from "@/lib/common";
import { getData } from "./data";

export default function TablePage() {
  const [loading, setLoading] = useState<boolean>(true);
  const [list, setList] = useState<apitypes.list[]>([]);
  const [searchTerm, setSearchTerm] = useState("");
  const [sortColumn, setSortColumn] = useState<keyof apitypes.list>("id");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("asc");
  const [filterStatus, setFilterStatus] = useState<"all" | "success" | "error">("all");

  // pagination, kept in the address: ?page=2&limit=50
  const [searchParams, setSearchParams] = useSearchParams();
  const limit = [25, 50, 100, 250].includes(Number(searchParams.get("limit"))) ? Number(searchParams.get("limit")) : 50;
  const requestedPage = Math.max(1, Number(searchParams.get("page")) || 1);
  const setPage = (page: number, newLimit = limit) => {
    setSearchParams(prev => {
      prev.set("page", String(page));
      prev.set("limit", String(newLimit));
      return prev;
    });
  };

  useEffect(() => {
    getData(setLoading, setList);
  }, []);


  const handleSort = (column: keyof apitypes.list) => {
    if (column === sortColumn) {
      setSortDirection(sortDirection === "asc" ? "desc" : "asc");
    } else {
      setSortColumn(column);
      setSortDirection("asc");
    }
  };

  const filteredAndSortedList = useMemo(() => {
    return list
      .filter((item) => {
        const matchesSearch =
          item.url.toLowerCase().includes(searchTerm.toLowerCase()) ||
          item.title.toLowerCase().includes(searchTerm.toLowerCase());
        const matchesStatus =
          filterStatus === "all" ||
          (filterStatus === "success" && item.response_code < 400) ||
          (filterStatus === "error" && item.response_code >= 400);
        return matchesSearch && matchesStatus;
      })
      .sort((a, b) => {
        if (a[sortColumn] < b[sortColumn]) return sortDirection === "asc" ? -1 : 1;
        if (a[sortColumn] > b[sortColumn]) return sortDirection === "asc" ? 1 : -1;
        return 0;
      });
  }, [list, searchTerm, sortColumn, sortDirection, filterStatus]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSortedList.length / limit));
  const page = Math.min(requestedPage, totalPages);
  const pageItems = filteredAndSortedList.slice((page - 1) * limit, page * limit);
  const first = filteredAndSortedList.length ? (page - 1) * limit + 1 : 0;
  const last = Math.min(page * limit, filteredAndSortedList.length);
  // the page numbers around the current one
  const pageNumbers = Array.from({ length: Math.min(7, totalPages) }, (_, i) =>
    Math.min(Math.max(1, page - 3), Math.max(1, totalPages - 6)) + i);

  // back to page 1 when the filters or the order change
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    if (requestedPage !== 1) setPage(1);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchTerm, filterStatus, sortColumn, sortDirection]);

  if (loading) return <WideSkeleton />;

  return (
    <>
      <div className="flex flex-col md:flex-row justify-between items-center space-y-2 md:space-y-0 md:space-x-2">
        <div className="flex items-center w-full md:w-auto">
          <Input
            placeholder="Filter by URL or title..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="mr-2"
          />
          <Button variant="outline" size="icon" onClick={() => setSearchTerm("")}>
            <XIcon className="h-4 w-4" />
          </Button>
        </div>
        <div className="flex items-center space-x-2 w-full md:w-auto">
          <Select value={filterStatus} onValueChange={(value: "all" | "success" | "error") => setFilterStatus(value)}>
            <SelectTrigger className="w-[180px]">
              <SelectValue placeholder="Filter by status" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All</SelectItem>
              <SelectItem value="success">Success</SelectItem>
              <SelectItem value="error">Error</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[100px]">Actions</TableHead>
              <TableHead className="w-[100px] cursor-pointer" onClick={() => handleSort("response_code")}>
                Code {sortColumn === "response_code" && <ArrowUpDown className="ml-2 h-4 w-4 inline" />}
              </TableHead>
              <TableHead className="cursor-pointer" onClick={() => handleSort("url")}>
                URL {sortColumn === "url" && <ArrowUpDown className="ml-2 h-4 w-4 inline" />}
              </TableHead>
              <TableHead className="cursor-pointer" onClick={() => handleSort("title")}>
                Title {sortColumn === "title" && <ArrowUpDown className="ml-2 h-4 w-4 inline" />}
              </TableHead>
              <TableHead className="cursor-pointer" onClick={() => handleSort("content_length")}>
                Size {sortColumn === "content_length" && <ArrowUpDown className="ml-2 h-4 w-4 inline" />}
              </TableHead>
              <TableHead>Protocol</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {pageItems.map(item => (
              <TableRow key={item.id}>
                <TableCell>
                  <Link to={`/screenshot/${item.id}`} className="text-blue-600 hover:underline">
                    View
                  </Link>
                </TableCell>
                <TableCell>
                  <Badge variant="outline" className={`${getStatusColor(item.response_code)}`}>
                    {item.response_code}
                  </Badge>
                </TableCell>
                <TableCell
                  className="break-all cursor-pointer font-mono max-w-[300px] truncate"
                  onClick={() => copyToClipboard(item.url, 'URL')}
                >
                  {item.url}
                </TableCell>
                <TableCell
                  className="break-all cursor-pointer max-w-[300px] truncate"
                  onClick={() => copyToClipboard(item.title, 'Title')}
                >
                  {item.title}
                </TableCell>
                <TableCell>{(item.content_length / 1024).toFixed(2)} KB</TableCell>
                <TableCell>{item.protocol}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <div className="mt-4 flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <Select value={String(limit)} onValueChange={(value) => setPage(1, Number(value))}>
            <SelectTrigger className="w-[90px]" aria-label="Rows per page">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {[25, 50, 100, 250].map(n => <SelectItem key={n} value={String(n)}>{n}</SelectItem>)}
            </SelectContent>
          </Select>
          <span>
            {first.toLocaleString()}–{last.toLocaleString()} of {filteredAndSortedList.length.toLocaleString()} results
            {filteredAndSortedList.length !== list.length && ` (filtered from ${list.length.toLocaleString()})`}
          </span>
        </div>
        {totalPages > 1 && (
          <div className="flex flex-wrap items-center gap-1" data-pager>
            <Button variant="outline" size="sm" onClick={() => setPage(1)} disabled={page === 1}>First</Button>
            <Button variant="outline" size="sm" onClick={() => setPage(page - 1)} disabled={page === 1} aria-label="Previous page">
              <ChevronLeftIcon className="h-4 w-4" />
            </Button>
            {pageNumbers.map(n => (
              <Button key={n} variant={n === page ? "secondary" : "outline"} size="sm" onClick={() => setPage(n)}>{n}</Button>
            ))}
            <Button variant="outline" size="sm" onClick={() => setPage(page + 1)} disabled={page === totalPages} aria-label="Next page">
              <ChevronRightIcon className="h-4 w-4" />
            </Button>
            <Button variant="outline" size="sm" onClick={() => setPage(totalPages)} disabled={page === totalPages}>Last</Button>
          </div>
        )}
      </div>
    </>
  );
}
