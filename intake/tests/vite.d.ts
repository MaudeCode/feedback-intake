// Vite's module glob, which convex-test loads the functions through. Vite itself is not a direct dependency.
interface ImportMeta {
  glob(pattern: string): Record<string, () => Promise<unknown>>;
}
