<script lang="ts">
  import ProfilesManager from '#lib/components/policy/ProfilesManager.svelte';
</script>

<div class="mb-6">
  <h1 class="text-2xl font-semibold text-(--text-primary)">Guardrail</h1>
  <p class="text-sm text-(--text-secondary) mt-1">
    Reads texts for hidden instructions and personal information. A profile says which texts are
    checked and what happens then; each workspace uses one profile.
  </p>
</div>

<ProfilesManager kind="guardrail" activate />
