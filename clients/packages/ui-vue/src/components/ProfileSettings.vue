<script setup lang="ts">
import { nextTick, onMounted, ref } from "vue";
import { useYAuth } from "../provider";

const { client, user, loading: userLoading } = useYAuth();

// Passkeys
const passkeys = ref<
	Array<{ id: string; name: string | null; created_at: string }>
>([]);
const passkeysLoading = ref(true);
const passkeyError = ref<string | null>(null);
const deletingPasskeys = ref(new Set<string>());
const confirmingPasskey = ref<string | null>(null);
const passkeyList = ref<HTMLElement | null>(null);

const askToDeletePasskey = async (id: string) => {
	confirmingPasskey.value = id;
	await nextTick();
	passkeyList.value
		?.querySelector<HTMLElement>("[data-passkey-delete-cancel]")
		?.focus();
};

const keepPasskey = async (id: string) => {
	confirmingPasskey.value = null;
	await nextTick();
	const deleteButtons =
		passkeyList.value?.querySelectorAll<HTMLElement>("[data-passkey-delete]") ?? [];
	for (const button of deleteButtons) {
		if (button.dataset.passkeyDelete === id) button.focus();
	}
};

// OAuth accounts
const oauthAccounts = ref<Array<{ provider: string; created_at: string }>>([]);
const oauthLoading = ref(true);
const oauthError = ref<string | null>(null);
const unlinkingOAuth = ref<string | null>(null);

// MFA state
const mfaUri = ref("");
const mfaSecret = ref("");
const mfaCode = ref("");
// The step-up factor for the MANAGEMENT actions (re-enroll, disable), as
// distinct from mfaCode, which confirms a new secret. Changing how the account
// authenticates must be proved with the factor being changed, so an account
// that already has 2FA supplies a current code here. Left empty for a first
// enrollment, where there is nothing to prove and nothing to lose.
const mfaStepUpCode = ref("");
const mfaBackupCodes = ref<string[]>([]);
const mfaStep = ref<"idle" | "setup" | "confirm" | "done">("idle");
const mfaError = ref<string | null>(null);
const mfaLoading = ref(false);

const fetchPasskeys = async () => {
	if (!client.passkey) {
		passkeysLoading.value = false;
		return;
	}
	passkeysLoading.value = true;
	try {
		// The huma-derived spec doesn't model the passkey-list response body
		// (typed `void`), but the endpoint returns `{ items: [...] }` at
		// runtime. Cast through the known wire shape.
		const resp = (await client.passkey.list()) as unknown as {
			items?: Array<{ id: string; name: string | null; created_at: string }> | null;
		};
		passkeys.value = resp.items ?? [];
	} catch {
		passkeys.value = [];
	} finally {
		passkeysLoading.value = false;
	}
};

const fetchOAuthAccounts = async () => {
	if (!client.oauth) {
		oauthLoading.value = false;
		return;
	}
	oauthLoading.value = true;
	try {
		oauthAccounts.value = (await client.oauth.accounts()).items ?? [];
	} catch {
		oauthAccounts.value = [];
	} finally {
		oauthLoading.value = false;
	}
};

onMounted(() => {
	fetchPasskeys();
	fetchOAuthAccounts();
});

const handleDeletePasskey = async (id: string) => {
	if (!client.passkey) return;
	confirmingPasskey.value = null;
	passkeyError.value = null;
	deletingPasskeys.value.add(id);

	try {
		await client.passkey.delete(id);
		await fetchPasskeys();
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		passkeyError.value = e.message;
	} finally {
		deletingPasskeys.value.delete(id);
	}
};

const handleUnlinkOAuth = async (provider: string) => {
	if (!client.oauth) return;
	oauthError.value = null;
	unlinkingOAuth.value = provider;

	try {
		await client.oauth.unlink(provider);
		await fetchOAuthAccounts();
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		oauthError.value = e.message;
	} finally {
		unlinkingOAuth.value = null;
	}
};

const handleMfaBegin = async () => {
	if (!client.mfa) {
		mfaError.value = "MFA is not available.";
		return;
	}
	mfaError.value = null;
	mfaLoading.value = true;

	try {
		const result = await client.mfa.setup(mfaStepUpCode.value || undefined);
		mfaUri.value = result.otpauth_url;
		mfaSecret.value = result.secret;
		mfaBackupCodes.value = result.backup_codes ?? [];
		mfaStep.value = "confirm";
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		mfaError.value = e.message;
	} finally {
		mfaLoading.value = false;
	}
};

const handleMfaConfirm = async (e: Event) => {
	e.preventDefault();
	if (!client.mfa) return;
	mfaError.value = null;
	mfaLoading.value = true;

	try {
		await client.mfa.confirm({ code: mfaCode.value });
		mfaStep.value = "done";
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		mfaError.value = e.message;
	} finally {
		mfaLoading.value = false;
	}
};

const handleMfaDisable = async () => {
	if (!client.mfa) return;
	mfaError.value = null;
	mfaLoading.value = true;

	try {
		await client.mfa.disable(mfaStepUpCode.value || undefined);
		mfaStep.value = "idle";
		mfaUri.value = "";
		mfaSecret.value = "";
		mfaCode.value = "";
		mfaStepUpCode.value = "";
		mfaBackupCodes.value = [];
	} catch (err) {
		const e = err instanceof Error ? err : new Error(String(err));
		mfaError.value = e.message;
	} finally {
		mfaLoading.value = false;
	}
};

const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
</script>

<template>
	<div class="space-y-8">
		<div v-if="userLoading" class="text-sm text-muted-foreground">
			Loading profile...
		</div>

		<template v-if="user">
			<!-- User info -->
			<section class="space-y-4">
				<h2 class="text-lg font-semibold tracking-tight">Profile</h2>
				<dl
					class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm"
				>
					<dt class="font-medium text-muted-foreground">Email</dt>
					<dd>{{ user.email }}</dd>

					<template v-if="user.display_name">
						<dt class="font-medium text-muted-foreground">
							Display name
						</dt>
						<dd>{{ user.display_name }}</dd>
					</template>

					<dt class="font-medium text-muted-foreground">
						Email verified
					</dt>
					<dd>{{ user.email_verified ? "Yes" : "No" }}</dd>

					<dt class="font-medium text-muted-foreground">Role</dt>
					<dd>{{ user.role }}</dd>
				</dl>
			</section>

			<!-- Passkeys -->
			<section v-if="client.passkey" class="space-y-4">
				<h2 class="text-lg font-semibold tracking-tight">Passkeys</h2>

				<div
					v-if="passkeyError"
					class="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
				>
					{{ passkeyError }}
				</div>

				<div
					v-if="passkeysLoading"
					class="text-sm text-muted-foreground"
				>
					Loading passkeys...
				</div>

				<template v-else>
					<p
						v-if="passkeys.length === 0"
						class="text-sm text-muted-foreground"
					>
						No passkeys registered.
					</p>

					<ul v-else ref="passkeyList" class="space-y-2">
						<li
							v-for="passkey in passkeys"
							:key="passkey.id"
							class="space-y-2 rounded-md border border-input px-3 py-2"
						>
							<div class="flex items-center justify-between">
								<div class="space-y-0.5">
									<span class="text-sm font-medium">
										{{ passkey.name ?? "Unnamed passkey" }}
									</span>
									<span
										class="block text-xs text-muted-foreground"
									>
										Added
										{{
											new Date(
												passkey.created_at,
											).toLocaleDateString()
										}}
									</span>
								</div>
								<button
									v-if="confirmingPasskey !== passkey.id"
									:data-passkey-delete="passkey.id"
									class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md border border-input bg-background px-3 text-xs font-medium shadow-sm transition-colors hover:bg-destructive hover:text-destructive-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
									type="button"
									:disabled="deletingPasskeys.has(passkey.id)"
									@click="askToDeletePasskey(passkey.id)"
								>
									{{
										deletingPasskeys.has(passkey.id)
											? "Deleting..."
											: "Delete"
									}}
								</button>
							</div>
							<div
								v-if="confirmingPasskey === passkey.id"
								class="flex flex-wrap items-center justify-between gap-2 rounded-md bg-destructive/10 px-3 py-2"
								role="alertdialog"
								:aria-label="`Delete ${passkey.name ?? 'Unnamed passkey'}`"
								data-testid="passkey-delete-confirm"
							>
								<p class="text-xs text-destructive">
									Delete
									<strong>{{ passkey.name ?? "Unnamed passkey" }}</strong>?
									You will no longer be able to sign in with it.
								</p>
								<div class="flex gap-2">
									<button
										class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md border border-input bg-background px-3 text-xs font-medium shadow-sm transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
										type="button"
										data-passkey-delete-cancel
										@click="keepPasskey(passkey.id)"
									>
										Cancel
									</button>
									<button
										class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md bg-destructive px-3 text-xs font-medium text-destructive-foreground shadow-sm transition-colors hover:bg-destructive/90 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
										type="button"
										@click="handleDeletePasskey(passkey.id)"
									>
										Delete passkey
									</button>
								</div>
							</div>
						</li>
					</ul>
				</template>
			</section>

			<!-- OAuth accounts -->
			<section v-if="client.oauth" class="space-y-4">
				<h2 class="text-lg font-semibold tracking-tight">
					Connected accounts
				</h2>

				<div
					v-if="oauthError"
					class="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
				>
					{{ oauthError }}
				</div>

				<div
					v-if="oauthLoading"
					class="text-sm text-muted-foreground"
				>
					Loading accounts...
				</div>

				<template v-else>
					<p
						v-if="oauthAccounts.length === 0"
						class="text-sm text-muted-foreground"
					>
						No connected accounts.
					</p>

					<ul v-else class="space-y-2">
						<li
							v-for="account in oauthAccounts"
							:key="account.provider"
							class="flex items-center justify-between rounded-md border border-input px-3 py-2"
						>
							<div class="space-y-0.5">
								<span class="text-sm font-medium">
									{{ capitalize(account.provider) }}
								</span>
								<span
									class="block text-xs text-muted-foreground"
								>
									Connected
									{{
										new Date(
											account.created_at,
										).toLocaleDateString()
									}}
								</span>
							</div>
							<button
								class="inline-flex h-8 cursor-pointer items-center justify-center rounded-md border border-input bg-background px-3 text-xs font-medium shadow-sm transition-colors hover:bg-destructive hover:text-destructive-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
								type="button"
								:disabled="unlinkingOAuth === account.provider"
								@click="handleUnlinkOAuth(account.provider)"
							>
								{{
									unlinkingOAuth === account.provider
										? "Unlinking..."
										: "Unlink"
								}}
							</button>
						</li>
					</ul>
				</template>
			</section>

			<!-- MFA setup -->
			<section v-if="client.mfa" class="space-y-4">
				<h2 class="text-lg font-semibold tracking-tight">
					Two-factor authentication
				</h2>

				<div
					v-if="mfaError"
					class="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
				>
					{{ mfaError }}
				</div>

				<div v-if="mfaStep === 'idle'" class="space-y-2">
					<label class="block space-y-1">
						<span class="text-sm text-muted-foreground">
							Current 2FA code — required if 2FA is already enabled, so that
							changing it is proved with the factor being changed. Leave
							blank when setting 2FA up for the first time.
						</span>
						<input
							v-model="mfaStepUpCode"
							class="h-9 w-40 rounded-md border border-input bg-background px-3 py-1 font-mono text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
							type="text"
							inputmode="numeric"
							autocomplete="one-time-code"
							placeholder="123456"
						/>
					</label>

					<div class="flex gap-2">
					<button
						class="inline-flex h-9 cursor-pointer items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground shadow transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
						type="button"
						:disabled="mfaLoading"
						@click="handleMfaBegin"
					>
						{{ mfaLoading ? "Setting up..." : "Set up 2FA" }}
					</button>

					<button
						class="inline-flex h-9 cursor-pointer items-center justify-center rounded-md border border-input bg-background px-4 py-2 text-sm font-medium shadow-sm transition-colors hover:bg-destructive hover:text-destructive-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
						type="button"
						:disabled="mfaLoading"
						@click="handleMfaDisable"
					>
						{{ mfaLoading ? "Disabling..." : "Disable 2FA" }}
					</button>
					</div>
				</div>

				<div v-if="mfaStep === 'confirm'" class="space-y-4">
					<p class="text-sm text-muted-foreground">
						Add this account to your authenticator app, then enter the
						verification code.
					</p>

					<div class="space-y-1">
						<span class="text-sm font-medium leading-none">
							OTP Auth URI
						</span>
						<code
							class="block w-full break-all rounded-md border border-input bg-muted px-3 py-2 text-xs"
						>
							{{ mfaUri }}
						</code>
					</div>

					<div class="space-y-1">
						<span class="text-sm font-medium leading-none">
							Manual entry key
						</span>
						<code
							class="block w-full break-all rounded-md border border-input bg-muted px-3 py-2 text-xs font-mono tracking-wider"
						>
							{{ mfaSecret }}
						</code>
					</div>

					<form class="space-y-4" @submit="handleMfaConfirm">
						<div class="space-y-2">
							<label
								class="text-sm font-medium leading-none"
								for="yauth-profile-mfa-code"
							>
								Verification code
							</label>
							<input
								id="yauth-profile-mfa-code"
								v-model="mfaCode"
								class="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-base shadow-sm transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 md:text-sm"
								name="mfa_code"
								type="text"
								inputmode="numeric"
								autocomplete="one-time-code"
								required
								:disabled="mfaLoading"
							/>
						</div>

						<button
							class="inline-flex h-9 w-full cursor-pointer items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground shadow transition-colors hover:bg-primary/90 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50"
							type="submit"
							:disabled="mfaLoading"
						>
							{{
								mfaLoading
									? "Verifying..."
									: "Verify and enable"
							}}
						</button>
					</form>
				</div>

				<div v-if="mfaStep === 'done'" class="space-y-4">
					<div
						class="rounded-md bg-emerald-500/10 px-3 py-2 text-sm text-emerald-600 dark:text-emerald-400"
					>
						Two-factor authentication is enabled. Save these backup
						codes in a safe place.
					</div>

					<ul class="space-y-1">
						<li
							v-for="code in mfaBackupCodes"
							:key="code"
							class="rounded-md border border-input bg-muted px-3 py-1.5 text-center font-mono text-sm tracking-wider"
						>
							{{ code }}
						</li>
					</ul>
				</div>
			</section>
		</template>
	</div>
</template>
