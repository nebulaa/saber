"use client";
import { Shell } from "../lib/shell.tsx";

export default function Failure() {
  return <Shell><h1>Could not read the Saber database</h1><p className="lead">The terminal running the dashboard says why. <a href="/">Try again</a></p></Shell>;
}
