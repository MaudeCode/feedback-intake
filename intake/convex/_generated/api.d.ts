/* eslint-disable */
/**
 * Generated `api` utility.
 *
 * THIS CODE IS AUTOMATICALLY GENERATED.
 *
 * To regenerate, run `npx convex dev`.
 * @module
 */

import type * as attachments from "../attachments.js";
import type * as attest from "../attest.js";
import type * as cleanup from "../cleanup.js";
import type * as crons from "../crons.js";
import type * as feed from "../feed.js";
import type * as feedback from "../feedback.js";
import type * as http from "../http.js";
import type * as http_attestation from "../http/attestation.js";
import type * as http_feed from "../http/feed.js";
import type * as http_operator from "../http/operator.js";
import type * as http_public from "../http/public.js";
import type * as http_publisher from "../http/publisher.js";
import type * as http_shared from "../http/shared.js";
import type * as http_tokens from "../http/tokens.js";
import type * as lib_appAttest from "../lib/appAttest.js";
import type * as lib_appAttestRoot from "../lib/appAttestRoot.js";
import type * as lib_appleApi from "../lib/appleApi.js";
import type * as lib_apps from "../lib/apps.js";
import type * as lib_budget from "../lib/budget.js";
import type * as lib_crypto from "../lib/crypto.js";
import type * as lib_der from "../lib/der.js";
import type * as lib_feed from "../lib/feed.js";
import type * as lib_feedback from "../lib/feedback.js";
import type * as lib_storage from "../lib/storage.js";
import type * as lib_streams from "../lib/streams.js";
import type * as lib_testflight from "../lib/testflight.js";
import type * as lib_tokens from "../lib/tokens.js";
import type * as testflight from "../testflight.js";
import type * as testflightActions from "../testflightActions.js";
import type * as tokenSigner from "../tokenSigner.js";

import type { ApiFromModules, FilterApi, FunctionReference } from "convex/server";

declare const fullApi: ApiFromModules<{
  attachments: typeof attachments;
  attest: typeof attest;
  cleanup: typeof cleanup;
  crons: typeof crons;
  feed: typeof feed;
  feedback: typeof feedback;
  http: typeof http;
  "http/attestation": typeof http_attestation;
  "http/feed": typeof http_feed;
  "http/operator": typeof http_operator;
  "http/public": typeof http_public;
  "http/publisher": typeof http_publisher;
  "http/shared": typeof http_shared;
  "http/tokens": typeof http_tokens;
  "lib/appAttest": typeof lib_appAttest;
  "lib/appAttestRoot": typeof lib_appAttestRoot;
  "lib/appleApi": typeof lib_appleApi;
  "lib/apps": typeof lib_apps;
  "lib/budget": typeof lib_budget;
  "lib/crypto": typeof lib_crypto;
  "lib/der": typeof lib_der;
  "lib/feed": typeof lib_feed;
  "lib/feedback": typeof lib_feedback;
  "lib/storage": typeof lib_storage;
  "lib/streams": typeof lib_streams;
  "lib/testflight": typeof lib_testflight;
  "lib/tokens": typeof lib_tokens;
  testflight: typeof testflight;
  testflightActions: typeof testflightActions;
  tokenSigner: typeof tokenSigner;
}>;

/**
 * A utility for referencing Convex functions in your app's public API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = api.myModule.myFunction;
 * ```
 */
export declare const api: FilterApi<typeof fullApi, FunctionReference<any, "public">>;

/**
 * A utility for referencing Convex functions in your app's internal API.
 *
 * Usage:
 * ```js
 * const myFunctionReference = internal.myModule.myFunction;
 * ```
 */
export declare const internal: FilterApi<typeof fullApi, FunctionReference<any, "internal">>;

export declare const components: {};
