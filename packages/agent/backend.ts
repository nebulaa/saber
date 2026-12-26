/** A judge reads hostile data and has no tools. Implementations must keep it that way. */
export interface LlmBackend {
  model: string;
  judge(prompt: string): Promise<string>;
}
