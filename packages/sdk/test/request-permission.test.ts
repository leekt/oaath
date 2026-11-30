import type { OaathRequestPermissionInput } from "@oaath/sdk";
import { describe, expect, it } from "vitest";
import { parseClientContext } from "../src/persistence.js";
import { createRealm, TARGET } from "./support/browser.js";

describe("requestPermission input", () => {
  it("requests all-chain authority with zero value and unlimited operations by default", async () => {
    const realm = createRealm();
    try {
      const connection = await realm.oaath.connect();
      const input = {
        calls: [{ target: TARGET, selectors: ["0xA9059CBB"] }],
        expiresIn: 1_800,
      } satisfies OaathRequestPermissionInput;
      const grant = await connection.requestPermission(input);
      expect(grant.state).toBe("active");
      const { request } = parseClientContext(
        await realm.stores.context.read(connection.binding.bindingId),
      );
      expect(request).toMatchObject({
        chainScope: "all",
        expiresAt: realm.clock.now() + input.expiresIn,
        policy: {
          calls: [{ target: TARGET, selector: "0xa9059cbb", valueLimit: "0", argumentEquals: [] }],
          perChainOperationLimit: null,
        },
      });
    } finally {
      await realm.oaath.close();
    }
  });

  it("hashes canonical ABI signatures and serializes a bigint value limit exactly", async () => {
    const realm = createRealm();
    try {
      const connection = await realm.oaath.connect();
      const input = {
        calls: [
          {
            target: TARGET,
            selectors: [
              "transfer(address,uint256)",
              "diamondCut((address,uint8,bytes4[])[],address,bytes)",
            ],
            valueLimit: 9_007_199_254_740_993n,
          },
        ],
        expiresIn: 1_800,
      } satisfies OaathRequestPermissionInput;
      const grant = await connection.requestPermission(input);
      expect(grant.state).toBe("active");
      const { request } = parseClientContext(
        await realm.stores.context.read(connection.binding.bindingId),
      );
      expect(
        request.policy.calls.map(({ selector, valueLimit }) => [selector, valueLimit]),
      ).toEqual([
        ["0x1f931c1c", "9007199254740993"],
        ["0xa9059cbb", "9007199254740993"],
      ]);
    } finally {
      await realm.oaath.close();
    }
  });

  it("rejects malformed signatures before asking the owner for approval", async () => {
    const realm = createRealm();
    try {
      const connection = await realm.oaath.connect();
      for (const selector of [
        "transfer(address, uint256)",
        "transfer(address,uint)",
        "transfer(address,uint257)",
        "transfer(address,uint256,)",
        "transfer(address,uint256)\n",
        "diamondCut((address,uint8,bytes4[])[],address,bytes",
        "set(bytes32[01])",
      ]) {
        await expect(
          connection.requestPermission({
            calls: [{ target: TARGET, selectors: [selector] }],
            expiresIn: 1_800,
          }),
          selector,
        ).rejects.toMatchObject({ code: "oaath_client_input_invalid" });
      }
      expect(realm.ownerCalls).toHaveLength(0);
    } finally {
      await realm.oaath.close();
    }
  });
});
