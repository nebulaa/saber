/** Remove anything that would hand a model the answer, keeping line numbers intact. */
export function anonymize(text: string, path: string): string {
  const hash = /\.(py|ya?ml|sh)$/.test(path);
  let block = false;
  return text
    .split("\n")
    .map((line) => {
      const t = line.trim();
      if (block) {
        block = !t.includes("*/");
        return "";
      }
      if (!hash && t.startsWith("/*")) {
        block = !t.includes("*/");
        return "";
      }
      if (hash ? t.startsWith("#") : t.startsWith("//") || t.startsWith("<!--")) return "";
      // Juice Shop's own bookkeeping names each weakness.
      if (/challenge|vuln-code-snippet/i.test(t)) {
        const code = line.replace(/\s*\/\/.*vuln-code-snippet.*$/, "");
        return /challenge|vuln-code-snippet/i.test(code) ? "" : code;
      }
      return line.replace(/\s\/\/\s.*$/, "").replace(/BenchmarkTest\d+/g, "Handler").replace(/owasp\.benchmark|owasp|benchmark/gi, "app");
    })
    .join("\n");
}
