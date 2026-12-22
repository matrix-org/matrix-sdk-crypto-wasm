/*
Copyright 2026 The Matrix.org Foundation C.I.C.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

import { DeviceId, OlmMachine, UserId, x509CertMatchesUserId } from "@matrix-org/matrix-sdk-crypto-wasm";

describe("X509SignFn", () => {
    test("is called with the signing user ID and the message", async () => {
        const userId = "@alice:example.org";
        const signer = jest.fn().mockRejectedValue(new Error("no certificate"));

        const machine = await OlmMachine.initialize(
            new UserId(userId),
            new DeviceId("DEVICE"),
            undefined,
            undefined,
            undefined,
            undefined,
            signer,
            () => Date.now() + 86_400_000,
        );

        await machine.bootstrapCrossSigning(true);

        expect(signer).toHaveBeenCalledTimes(1);
        const [signingUserId, message] = signer.mock.calls[0];
        expect(signingUserId).toBeInstanceOf(UserId);
        expect(signingUserId.toString()).toEqual(userId);
        expect(JSON.parse(new TextDecoder().decode(message)).user_id).toEqual(userId);
    });
});

describe("x509CertMatchesUserId", () => {
    test("returns false for unparseable cert", () => {
        const result = x509CertMatchesUserId(new UserId("@a:example.com"), "abc");
        expect(result).toBe(false);
    });
});
