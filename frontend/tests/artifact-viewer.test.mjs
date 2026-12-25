import { test } from "node:test";
import assert from "node:assert/strict";
import { classifyArtifact } from "../public/artifact-viewer.js";

test("classifyArtifact detects image / document / data kinds", () => {
  assert.deepEqual(classifyArtifact("shot.png", "image/png"), { image: true, doc: false, data: false });
  assert.deepEqual(classifyArtifact("report.pdf", "application/pdf"), { image: false, doc: true, data: false });
  assert.deepEqual(classifyArtifact("slides.pptx", ""), { image: false, doc: true, data: false });
  assert.deepEqual(classifyArtifact("users.json", "application/json"), { image: false, doc: false, data: true });
  assert.deepEqual(classifyArtifact("bundle.zip", "application/zip"), { image: false, doc: false, data: true });
  assert.deepEqual(classifyArtifact("unknown.bin", "application/octet-stream"), { image: false, doc: false, data: false });
  assert.equal(classifyArtifact("", "image/jpeg").image, true, "content-type fallback for images");
});
