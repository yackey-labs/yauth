<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { isSafeRedirect } from "../safe-redirect";

const props = defineProps<{
	/** Human-readable client name; falls back to clientId. */
	clientName?: string;
	clientId?: string;
	/**
	 * Host a self-published client serves its metadata document from (the
	 * consent payload's `client.host`). When set, the screen shows it beside
	 * the name and marks the client as self-published: nobody on this server
	 * reviewed the name.
	 */
	clientHost?: string;
	/**
	 * True when this request sends the code to localhost (the payload's
	 * `client.loopback_redirect`). Any program on the user's
	 * machine can listen there, so the screen warns that the name cannot be
	 * verified.
	 */
	loopbackRedirect?: boolean;
	/** Scope identifiers the client requested (from the consent payload). */
	scopes?: string[];
	/**
	 * Per-scope human-readable descriptions, keyed by scope name. Mirror your
	 * server's `mcpauth.Config.Scopes` catalog here so the consent screen shows
	 * plain language instead of raw scope strings.
	 */
	scopeDescriptions?: Record<string, string>;
	/** Signed request id from the GET /oauth/authorize consent payload. */
	requestId: string;
	/** Signed CSRF token from the GET /oauth/authorize consent payload. */
	csrfToken: string;
	/** Auth API base URL (default "/api/auth"). */
	authBaseUrl?: string;
	/**
	 * The app's logo (the payload's `client.logo_uri`). Shown only when it is
	 * an https URL, so the page never loads mixed content.
	 */
	clientLogoUri?: string;
	/** Display name of the signed-in user (the payload's `user.display_name`). */
	userName?: string;
	/** Email of the signed-in user (the payload's `user.email`). */
	userEmail?: string;
	/**
	 * Drop the screen's own padding (`p-6`) so the host's container sets the
	 * spacing, e.g. when the screen sits inside a card. Width and centring stay.
	 */
	noPadding?: boolean;
}>();

const emit = defineEmits<{
	result: [approved: boolean];
	error: [error: Error];
	/**
	 * The decision was refused with 401: the session ended while the prompt
	 * was open. Sign the user in again and reload the authorization request.
	 * `error` is emitted as well, after this.
	 */
	sessionExpired: [];
}>();

const loading = ref(false);
const sessionEnded = ref(false);
const error = ref<string | null>(null);

watch(
	() => [props.requestId, props.csrfToken],
	() => {
		sessionEnded.value = false;
		error.value = null;
	},
);

const displayName = computed(
	() => props.clientName?.trim() || props.clientId || "An application",
);

const signedInName = computed(() => props.userName?.trim() || undefined);
const signedInEmail = computed(() => props.userEmail?.trim() || undefined);

const logoSrc = computed(() => {
	if (!props.clientLogoUri) return undefined;
	try {
		return new URL(props.clientLogoUri).protocol === "https:" ? props.clientLogoUri : undefined;
	} catch {
		return undefined;
	}
});

const handleDecision = async (approved: boolean) => {
	error.value = null;
	loading.value = true;
	try {
		const baseUrl = props.authBaseUrl ?? "/api/auth";
		const response = await fetch(`${baseUrl}/oauth2/consent`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			credentials: "include",
			body: JSON.stringify({
				request_id: props.requestId,
				csrf_token: props.csrfToken,
				approved,
			}),
		});

		if (response.status === 401) {
			sessionEnded.value = true;
			const message = "Your session has expired. Sign in again to continue.";
			error.value = message;
			emit("sessionExpired");
			emit("error", new Error(message));
			return;
		}
		const body = await response.json().catch(() => null);
		if (!response.ok) {
			throw new Error(
				body?.error_description ?? body?.error ?? "Authorization failed",
			);
		}
		// The server mints the code and returns the redirect URL (both on
		// approval and on denial, which carries error=access_denied).
		if (body?.redirect_url) {
			if (!isSafeRedirect(body.redirect_url)) {
				throw new Error("Blocked unsafe redirect target");
			}
			window.location.assign(body.redirect_url);
			return;
		}
		emit("result", approved);
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		error.value = e.message;
		emit("error", e);
	} finally {
		loading.value = false;
	}
};
</script>

<template>
	<div :class="['mx-auto max-w-md space-y-6', { 'p-6': !noPadding }]">
		<div class="space-y-2 text-center">
			<img
				v-if="logoSrc"
				:src="logoSrc"
				:alt="`${displayName} logo`"
				class="mx-auto h-12 w-12 rounded-md object-contain"
				data-testid="consent-client-logo"
				referrerpolicy="no-referrer"
			/>
			<h2 class="text-2xl font-semibold tracking-tight">
				Authorize {{ displayName }}
			</h2>
			<p class="text-sm text-muted-foreground">
				<strong>{{ displayName }}</strong> is requesting access to your
				account.
			</p>
			<p
				v-if="clientHost"
				class="text-xs text-muted-foreground"
				data-testid="consent-client-host"
			>
				Published by <code>{{ clientHost }}</code>
				<span class="ml-1 rounded border px-1">Self-published</span>
				<br />
				This app describes itself; its name has not been reviewed.
			</p>
		</div>

		<p
			v-if="signedInName || signedInEmail"
			class="text-center text-sm text-muted-foreground"
			data-testid="consent-signed-in-user"
		>
			Signed in as
			<strong>{{ signedInName ?? signedInEmail }}</strong>
			<span v-if="signedInName && signedInEmail"> ({{ signedInEmail }})</span>
		</p>

		<div
			v-if="loopbackRedirect"
			class="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm"
			data-testid="consent-loopback-warning"
		>
			This app sends you back to a program on your own computer (localhost),
			so its name cannot be verified. Only continue if you just started it
			yourself.
		</div>

		<div
			v-if="error"
			class="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
			role="alert"
		>
			{{ error }}
		</div>

		<div
			v-if="scopes && scopes.length > 0"
			class="space-y-3 rounded-md border p-4"
		>
			<p class="text-sm font-medium">
				This application is requesting the following permissions:
			</p>
			<ul class="space-y-2">
				<li
					v-for="scope in scopes"
					:key="scope"
					class="flex items-start gap-2 text-sm"
				>
					<svg
						class="mt-0.5 h-4 w-4 shrink-0 text-primary"
						fill="none"
						stroke="currentColor"
						viewBox="0 0 24 24"
						aria-label="Checkmark"
						role="img"
					>
						<path
							stroke-linecap="round"
							stroke-linejoin="round"
							stroke-width="2"
							d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"
						/>
					</svg>
					<span>
						{{ scopeDescriptions?.[scope] ?? scope }}
						<code
							v-if="scopeDescriptions?.[scope]"
							class="ml-1 text-xs text-muted-foreground"
						>
							{{ scope }}
						</code>
					</span>
				</li>
			</ul>
		</div>

		<div class="flex gap-3">
			<button
				class="inline-flex h-9 flex-1 cursor-pointer items-center justify-center rounded-md border border-input bg-background px-4 py-2 text-sm font-medium shadow-sm transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
				type="button"
				:disabled="loading || sessionEnded"
				@click="handleDecision(false)"
			>
				Deny
			</button>
			<button
				class="inline-flex h-9 flex-1 cursor-pointer items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground shadow transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
				type="button"
				:disabled="loading || sessionEnded"
				@click="handleDecision(true)"
			>
				{{ loading ? "Authorizing..." : "Authorize" }}
			</button>
		</div>

		<p class="text-center text-xs text-muted-foreground">
			By authorizing, you allow this application to access your account with
			the permissions listed above.
		</p>
	</div>
</template>
