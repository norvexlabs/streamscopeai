<script lang="ts">
  import '@fontsource-variable/archivo';
  import '@fontsource-variable/inter';
  import '../app.css';
  import ToastHost from '#lib/components/ToastHost.svelte';
  import NavigationProgress from '#lib/components/NavigationProgress.svelte';
  import HydrationGate from '#lib/components/HydrationGate.svelte';
  import AskHost from '#lib/components/AskHost.svelte';
  import UnsavedGuard from '#lib/components/UnsavedGuard.svelte';

  let { children } = $props();
</script>

<ToastHost />
<NavigationProgress />
<UnsavedGuard />
<AskHost />

<!-- Top-level shell: global toast host + page background. Authenticated chrome
     (sidebar/header) lives in the per-tenant layouts (t/[slug], portal/t/[slug]);
     public routes (login, setup, invite, oidc) render bare here. -->
<HydrationGate class="min-h-screen bg-(--bg-primary)">
  {@render children()}
</HydrationGate>
