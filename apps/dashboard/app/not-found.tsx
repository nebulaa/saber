import { Shell } from "../lib/shell.tsx";

export default function NotFound() {
  return <Shell><h1>Page not found</h1><p className="lead">This run or finding is not in the database. <a href="/runs">See all targets</a></p></Shell>;
}
