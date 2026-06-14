#!/usr/bin/env node

import fs from "node:fs/promises";
import path from "node:path";

const CDP_HTTP = process.env.PROTON_CDP_HTTP?.trim() || "http://127.0.0.1:18800";
const INBOX_URL = process.env.PROTON_INBOX_URL?.trim() || "https://mail.proton.me/u/0/inbox";
const TMP_DIR = process.env.PROTON_DIGEST_TMP_DIR?.trim() || "/tmp/proton_mail_digest";
const SCREENSHOT_PATH =
  process.env.PROTON_DIGEST_SCREENSHOT?.trim() ||
  path.join(TMP_DIR, `mail-screenshot-${Date.now()}.png`);
const HTTP_TIMEOUT_MS = Number(process.env.PROTON_CDP_HTTP_TIMEOUT_MS || 10000);
const COMMAND_TIMEOUT_MS = Number(process.env.PROTON_CDP_COMMAND_TIMEOUT_MS || 15000);

const SUMMARY_EXPR = `(() => {
  const hasLoginInput = !!(
    document.querySelector("input[placeholder='Email or username']") ||
    document.querySelector("input[name='username']") ||
    document.querySelector("input[type='password']")
  );
  const hasSigninBtn = [...document.querySelectorAll("button")].some((b) =>
    /Sign in|登录/i.test((b.textContent || "").trim()),
  );
  const loginRequired =
    /account\\.proton\\.me/.test(location.href) || (hasLoginInput && hasSigninBtn);
  const rows = [...document.querySelectorAll("[data-testid^='message-item:']")];
  const visibleItems = rows
    .map((row) => {
      const sender =
        row.querySelector("[data-testid='message-row:sender-address']")?.textContent?.trim() ||
        "";
      const subject =
        row.querySelector("[data-testid='message-row:subject']")?.textContent?.trim() || "";
      const date =
        row.querySelector("[data-testid='item-date-simple']")?.textContent?.trim() || "";
      const rowTestId = row.getAttribute("data-testid") || "";
      const unread =
        row.classList.contains("unread") ||
        /(^|\\s)unread(\\s|$)/i.test(row.className || "") ||
        /未读邮件|unread/i.test(row.innerText || "");
      const raw = (row.innerText || "").replace(/\\s+/g, " ").trim().slice(0, 240);
      return { sender, subject, date, rowTestId, unread, raw };
    })
    .filter((item) => item.sender || item.subject)
    .slice(0, 30);
  const items = visibleItems.filter((item) => item.unread);
  const hint = (document.body.innerText.match(/收件箱\\s*(\\d+)\\s*项未读会话/) || [])[1] || null;
  return {
    ok: true,
    loginRequired,
    hint: hint ? Number(hint) : null,
    count: items.length,
    items,
    visibleCount: visibleItems.length,
    visibleItems,
    bodyText: (document.body.innerText || "").slice(0, 4000),
    url: location.href,
    title: document.title,
    ts: new Date().toISOString(),
  };
})()`;

const DETAIL_EXPR = `(() => {
  const normalize = (value) =>
    String(value || "")
      .replace(/\\u00a0/g, " ")
      .replace(/\\n{3,}/g, "\\n\\n")
      .trim();

  const iframeTexts = [...document.querySelectorAll("iframe[data-testid='content-iframe'], iframe[title='邮件内容']")]
    .map((iframe) => {
      try {
        return normalize(iframe.contentDocument?.body?.innerText || iframe.contentWindow?.document?.body?.innerText || "");
      } catch {
        return "";
      }
    })
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);

  const bodyText = iframeTexts[0] || "";
  const roots = [...document.querySelectorAll("main, [role='main'], article, [data-testid='message-view']")];
  const texts = roots
    .map((el) => normalize(el.innerText || ""))
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);
  const text = (bodyText || texts[0] || normalize(document.body.innerText || "")).slice(0, 12000);
  return {
    ok: true,
    text,
    title: document.title,
    href: location.href,
    bodyText: bodyText.slice(0, 12000),
  };
})()`;

function clickRowExpr(rowTestId) {
  return `(() => {
    const targetTestId = ${JSON.stringify(rowTestId)};
    const row = [...document.querySelectorAll("[data-testid^='message-item:']")].find(
      (candidate) => (candidate.getAttribute("data-testid") || "") === targetTestId,
    );
    if (!row) {
      return { ok: false, reason: "row_not_found", rowTestId: targetTestId };
    }
    const sender =
      row.querySelector("[data-testid='message-row:sender-address']")?.textContent?.trim() || "";
    const subject =
      row.querySelector("[data-testid='message-row:subject']")?.textContent?.trim() || "";
    row.click();
    return { ok: true, sender, subject, rowTestId: targetTestId };
  })()`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchJson(url, init = {}) {
  let response;
  try {
    response = await fetch(url, { ...init, signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) });
  } catch (error) {
    const details = [
      `${init.method || "GET"} ${url} failed`,
      error?.name || "FetchError",
      error?.message || String(error),
      error?.cause?.code || "",
      error?.cause?.message || "",
    ]
      .filter(Boolean)
      .join(" | ");
    throw new Error(details);
  }
  if (!response.ok) {
    throw new Error(`${init.method || "GET"} ${url} failed: ${response.status} ${response.statusText}`);
  }
  return await response.json();
}

async function listTargets() {
  const targets = await fetchJson(`${CDP_HTTP}/json/list`);
  if (!Array.isArray(targets)) {
    throw new Error("CDP /json/list did not return an array");
  }
  return targets;
}

async function openTarget(url) {
  return await fetchJson(`${CDP_HTTP}/json/new?${encodeURIComponent(url)}`, { method: "PUT" });
}

function chooseInboxTarget(targets) {
  const pages = targets.filter((target) => target.type === "page" && String(target.url || "").includes("mail.proton.me"));
  return (
    pages.find((target) => String(target.url || "").startsWith(INBOX_URL)) ||
    pages.find((target) => String(target.url || "").includes("/u/0/inbox")) ||
    null
  );
}

async function withCdp(wsUrl, fn) {
  const socket = new WebSocket(wsUrl);
  const pending = new Map();
  let nextId = 1;

  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP command timed out: ${method}`));
      }, COMMAND_TIMEOUT_MS);
      socket.send(JSON.stringify({ id, method, params }));
      pending.set(id, {
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
    });

  const opened = new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener(
      "error",
      (event) => reject(new Error(`CDP websocket open failed: ${event.message || event.type || "unknown"}`)),
      { once: true },
    );
    setTimeout(() => reject(new Error("CDP websocket open timed out")), COMMAND_TIMEOUT_MS);
  });

  socket.addEventListener("message", (event) => {
    const payload = JSON.parse(String(event.data));
    if (!payload.id) {
      return;
    }
    const deferred = pending.get(payload.id);
    if (!deferred) {
      return;
    }
    pending.delete(payload.id);
    if (payload.error) {
      deferred.reject(new Error(payload.error.message || JSON.stringify(payload.error)));
      return;
    }
    deferred.resolve(payload.result);
  });

  await opened;

  try {
    return await fn(send);
  } finally {
    for (const deferred of pending.values()) {
      deferred.reject(new Error("CDP socket closed before command completed"));
    }
    pending.clear();
    socket.close();
  }
}

async function runtimeEvaluate(wsUrl, expression) {
  return await withCdp(wsUrl, async (send) => {
    const result = await send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (result.exceptionDetails) {
      const description =
        result.exceptionDetails.exception?.description ||
        result.exceptionDetails.text ||
        "Runtime.evaluate failed";
      throw new Error(description);
    }
    return result.result?.value;
  });
}

async function waitUntilReady(wsUrl, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const readyState = await runtimeEvaluate(wsUrl, "document.readyState");
    if (readyState === "complete" || readyState === "interactive") {
      return;
    }
    await sleep(500);
  }
  throw new Error(`page did not become ready within ${timeoutMs}ms`);
}

async function waitForInboxRows(wsUrl, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = await runtimeEvaluate(
      wsUrl,
      `(() => ({
        rowCount: document.querySelectorAll("[data-testid^='message-item:']").length,
        bodyText: (document.body.innerText || "").slice(0, 2000)
      }))()`,
    );
    if ((result?.rowCount || 0) > 0) {
      return;
    }
    if (/没有邮件|No messages|No conversations/i.test(String(result?.bodyText || ""))) {
      return;
    }
    await sleep(500);
  }
  throw new Error("inbox rows did not appear before timeout");
}

async function fetchInboxSummary(wsUrl) {
  return JSON.parse(await runtimeEvaluate(wsUrl, `JSON.stringify(${SUMMARY_EXPR})`));
}

async function waitForStableInboxSummary(wsUrl, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let lastSummary = null;
  while (Date.now() < deadline) {
    const summary = await fetchInboxSummary(wsUrl);
    lastSummary = summary;
    if (summary.loginRequired) {
      return summary;
    }
    if ((summary.visibleCount || 0) > 0) {
      return summary;
    }
    if (/没有邮件|No messages|No conversations/i.test(String(summary.bodyText || ""))) {
      return summary;
    }
    await sleep(500);
  }
  throw new Error(
    `stable inbox summary timeout: visibleCount=${lastSummary?.visibleCount || 0}, count=${lastSummary?.count || 0}`,
  );
}

async function navigateTo(wsUrl, url) {
  await withCdp(wsUrl, async (send) => {
    await send("Page.enable");
    await send("Page.navigate", { url });
  });
}

async function captureScreenshot(wsUrl, outputPath) {
  await withCdp(wsUrl, async (send) => {
    await send("Page.enable");
    const metrics = await send("Page.getLayoutMetrics");
    const cssSize = metrics.cssContentSize || metrics.contentSize || { width: 1280, height: 720 };
    const width = Math.max(1280, Math.ceil(cssSize.width || 1280));
    const height = Math.max(720, Math.ceil(cssSize.height || 720));
    await send("Emulation.setDeviceMetricsOverride", {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: false,
      screenWidth: width,
      screenHeight: height,
    });
    try {
      const shot = await send("Page.captureScreenshot", {
        format: "png",
        fromSurface: true,
        captureBeyondViewport: true,
      });
      await fs.writeFile(outputPath, Buffer.from(shot.data, "base64"));
    } finally {
      await send("Emulation.clearDeviceMetricsOverride");
    }
  });
}

async function main() {
  await fs.mkdir(TMP_DIR, { recursive: true });

  let target = chooseInboxTarget(await listTargets());
  if (!target) {
    target = await openTarget(INBOX_URL);
  }
  if (!target?.webSocketDebuggerUrl) {
    throw new Error("failed to locate Proton inbox websocket debugger URL");
  }

  await navigateTo(target.webSocketDebuggerUrl, INBOX_URL);
  await waitUntilReady(target.webSocketDebuggerUrl, 15000);
  await waitForInboxRows(target.webSocketDebuggerUrl, 30000);

  const summary = await waitForStableInboxSummary(target.webSocketDebuggerUrl, 15000);

  let detail = null;
  const details = [];
  let screenshotMode = summary.loginRequired ? "login" : "inbox";
  const perMessageScreenshotPaths = [];

  const candidateItems =
    summary.count > 0 ? summary.items || [] : (summary.visibleItems || []).slice(0, 1);

  if (!summary.loginRequired && candidateItems.length > 0) {
    for (const [index, item] of candidateItems.entries()) {
      if (!item?.rowTestId) {
        continue;
      }
      const clicked = await runtimeEvaluate(target.webSocketDebuggerUrl, clickRowExpr(item.rowTestId));
      if (!clicked?.ok) {
        details.push({
          sender: item.sender || "",
          subject: item.subject || "",
          rowTestId: item.rowTestId,
          error: clicked?.reason || "row_click_failed",
          text: "",
        });
        continue;
      }
      screenshotMode = "detail";
      await sleep(1800);
      detail = await runtimeEvaluate(target.webSocketDebuggerUrl, DETAIL_EXPR);
      const itemScreenshotPath = path.join(
        TMP_DIR,
        `mail-detail-${String(index + 1).padStart(2, "0")}-${Date.now()}.png`,
      );
      await captureScreenshot(target.webSocketDebuggerUrl, itemScreenshotPath);
      perMessageScreenshotPaths.push(itemScreenshotPath);
      summary.firstSender = summary.firstSender || clicked.sender || "";
      summary.firstSubject = summary.firstSubject || clicked.subject || "";
      if (summary.count === 0) {
        summary.fallbackMode = "latest_visible_message";
      }
      details.push({
        sender: clicked.sender || item.sender || "",
        subject: clicked.subject || item.subject || "",
        date: item.date || "",
        rowTestId: item.rowTestId,
        fallbackMode: summary.count === 0 ? "latest_visible_message" : "",
        text: detail?.text || "",
        href: detail?.href || "",
        title: detail?.title || "",
        screenshotPath: itemScreenshotPath,
      });
    }
  }

  await captureScreenshot(target.webSocketDebuggerUrl, SCREENSHOT_PATH);

  const result = {
    ok: true,
    targetId: target.id || target.targetId || "",
    targetUrl: target.url || "",
    wsUrl: target.webSocketDebuggerUrl,
    summary,
    detail,
    details,
    screenshotPath: SCREENSHOT_PATH,
    perMessageScreenshotPaths,
    screenshotMode,
  };

  console.log(JSON.stringify(result, null, 2));
}

main().catch((error) => {
  const lines = [error?.message || String(error)];
  if (error?.cause?.message) {
    lines.push(`cause: ${error.cause.message}`);
  }
  if (error?.cause?.code) {
    lines.push(`cause_code: ${error.cause.code}`);
  }
  if (error?.stack) {
    lines.push(error.stack);
  }
  console.error(lines.filter(Boolean).join("\n"));
  process.exit(1);
});
