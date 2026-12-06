import { flushPromises, mount } from "@vue/test-utils";
import { describe, expect, it, vi } from "vitest";
import { ref } from "vue";
import { type YAuthContext, YAuthKey } from "../provider";
import ProfileSettings from "./ProfileSettings.vue";

function mountWithPasskeys(remove = vi.fn().mockResolvedValue(undefined)) {
	const ctx = {
		client: {
			passkey: {
				list: vi.fn().mockResolvedValue({
					items: [{ id: "pk1", name: "Work laptop", created_at: "2026-01-01T00:00:00Z" }],
				}),
				delete: remove,
			},
		} as never,
		user: ref({ id: "u1", email: "alice@example.com", role: "user" }) as never,
		loading: ref(false) as never,
		mustChangePassword: ref(false) as never,
		refetch: vi.fn(),
		flagMustChangePassword: vi.fn(),
	} satisfies YAuthContext;
	const wrapper = mount(ProfileSettings, {
		attachTo: document.body,
		global: { provide: { [YAuthKey as symbol]: ctx } },
	});
	return { wrapper, remove };
}

const button = (wrapper: ReturnType<typeof mount>, label: string) =>
	wrapper.findAll("button").find((b) => b.text() === label);

describe("ProfileSettings passkeys", () => {
	it("asks for confirmation before deleting a passkey", async () => {
		const { wrapper, remove } = mountWithPasskeys();
		await flushPromises();

		await button(wrapper, "Delete")!.trigger("click");
		expect(remove).not.toHaveBeenCalled();
		const prompt = wrapper.find("[data-testid='passkey-delete-confirm']");
		expect(prompt.text()).toContain("Work laptop");

		await button(wrapper, "Delete passkey")!.trigger("click");
		await flushPromises();
		expect(remove).toHaveBeenCalledWith("pk1");
	});

	it("keeps the passkey when the user cancels", async () => {
		const { wrapper, remove } = mountWithPasskeys();
		await flushPromises();

		await button(wrapper, "Delete")!.trigger("click");
		await button(wrapper, "Cancel")!.trigger("click");
		await flushPromises();

		expect(remove).not.toHaveBeenCalled();
		expect(wrapper.find("[data-testid='passkey-delete-confirm']").exists()).toBe(false);
		expect(wrapper.text()).toContain("Work laptop");
	});

	it("moves focus into the confirmation, and back to Delete on cancel", async () => {
		const { wrapper } = mountWithPasskeys();
		await flushPromises();

		await button(wrapper, "Delete")!.trigger("click");
		await flushPromises();
		expect(document.activeElement).toBe(button(wrapper, "Cancel")!.element);

		await button(wrapper, "Cancel")!.trigger("click");
		await flushPromises();
		expect(document.activeElement).toBe(button(wrapper, "Delete")!.element);
		wrapper.unmount();
	});
});
