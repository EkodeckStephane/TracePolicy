# Proton Drive SDK access probe — 29 November 2026

## Purpose

Continue the planned acquisition of a single official LID-DS 2021 scenario archive without using an undocumented download endpoint or hand-rolling the Proton cryptographic exchange.

## Work completed

- Consulted the official Proton Drive SDK documentation. It identifies the TypeScript SDK as the supported client and exposes URL-access authentication, folder enumeration, and verified stream download through `ProtonDriveClient`.
- Installed `@protontech/drive-sdk` 0.24.0 and `tsx` into the project temporary directory only; neither dependency nor any credential was added to the repository.
- Probed the SDK's documented crypto dependency path in Node 25. The Proton crypto package imports the `openpgp/lightweight` subpath, which its package export map exposes only for browser builds. The Node/tsx probe therefore failed before SDK initialization. The SDK README also says its documentation is still being prepared.
- No URL-access authentication, share listing, file download, archive integrity check, or scenario evaluation was completed.

## Assessment and next step

The official SDK is the appropriate access route, but this Node setup is not a supported runtime for the SDK's browser-oriented crypto dependency. Do not bypass that boundary by calling internal SDK APIs or implementing the crypto exchange manually. Continue only through a supported browser-based Proton SDK setup, or acquire the official 2021 scenario ZIP through the dataset owner's public interface and place the original bytes in the designated research input directory.

This probe does not change the experimental evidence. The evaluator's synthetic tests remain verified, but no second LID-DS scenario has been evaluated. G8 remains **NOT VERIFIED** and the overall scientific decision remains **NO-GO**.

## Sources

- [Official Proton Drive SDK README](https://github.com/ProtonDriveApps/sdk/blob/main/client/README.md)
- [Proton Drive public link client API](https://github.com/ProtonDriveApps/sdk/blob/main/client/js/src/protonDrivePublicLinkClient.ts)
- [Official LID-DS repository](https://github.com/LID-DS/LID-DS)
