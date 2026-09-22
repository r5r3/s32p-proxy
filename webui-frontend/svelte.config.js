import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";

// TypeScript inside `<script lang="ts">`, and nothing else. No SSR, no
// adapter: the backend serves static files (design §6.1).
export default { preprocess: vitePreprocess() };
