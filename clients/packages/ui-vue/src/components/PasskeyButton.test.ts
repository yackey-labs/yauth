import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { type YAuthContext, YAuthKey } from "../provider";
import PasskeyButton from "./PasskeyButton.vue";

vi.mock("@simplewebauthn/browser", () => ({
	startRegistration: vi.fn().mockResolvedValue({ id: "cred" }),
	startAuthentication: vi.fn(),
}));

let registerFinish: ReturnType<typeof vi.fn>;

function mountRegister(props: Record<string, unknown> = {}) {
	registerFinish = vi.fn().mockResolvedValue(undefined);
	const ctx = {
		client: {
			passkey: {
				registerBegin: vi.fn().mockResolvedValue({
					options: { publicKey: {} },
					challenge_id: "ch",
				}),
				registerFinish,
			},
		},
	} as unknown as YAuthContext;
	return mount(PasskeyButton, {
		props: { mode: "register", ...props },
		global: { provide: { [YAuthKey as symbol]: ctx } },
	});
}

describe("PasskeyButton naming", () => {
	beforeEach(() => {
		vi.clearAllMocks();
	});

	it("names a new passkey 'Passkey' when the host sets nothing", async () => {
		const wrapper = mountRegister();
		expect(wrapper.find("input").exists()).toBe(false);
		await wrapper.find("button").trigger("click");
		await flushPromises();

		expect(registerFinish).toHaveBeenCalledWith(expect.objectContaining({ name: "Passkey" }));
	});

	it("uses the name the host passes", async () => {
		const wrapper = mountRegister({ passkeyName: "Office YubiKey" });
		await wrapper.find("button").trigger("click");
		await flushPromises();

		expect(registerFinish).toHaveBeenCalledWith(
			expect.objectContaining({ name: "Office YubiKey" }),
		);
	});

	it("lets the user name the passkey when the host asks", async () => {
		const wrapper = mountRegister({ askForName: true });
		const input = wrapper.find("input");
		expect(wrapper.find(`label[for='${input.attributes("id")}']`).text()).toBe("Passkey name");

		await input.setValue("  My phone  ");
		await wrapper.find("button").trigger("click");
		await flushPromises();

		expect(registerFinish).toHaveBeenCalledWith(expect.objectContaining({ name: "My phone" }));
	});

	it("clears the typed name once the passkey is registered", async () => {
		const wrapper = mountRegister({ askForName: true });
		await wrapper.find("input").setValue("My phone");
		await wrapper.find("button").trigger("click");
		await flushPromises();

		expect((wrapper.find("input").element as HTMLInputElement).value).toBe("");
	});

	it("falls back to the default name when the user leaves it blank", async () => {
		const wrapper = mountRegister({ askForName: true, passkeyName: "Laptop" });
		await wrapper.find("input").setValue("   ");
		await wrapper.find("button").trigger("click");
		await flushPromises();

		expect(registerFinish).toHaveBeenCalledWith(expect.objectContaining({ name: "Laptop" }));
	});

	it("never shows the name field when signing in", () => {
		const wrapper = mount(PasskeyButton, {
			props: { mode: "login", askForName: true },
			global: { provide: { [YAuthKey as symbol]: { client: { passkey: {} } } } },
		});
		expect(wrapper.find("input").exists()).toBe(false);
	});
});
