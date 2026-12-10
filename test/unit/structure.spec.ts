import { describe, expect, it } from "vitest";
import { selectBodies, structureToBodyParts } from "../../src/mapping/structure.js";

describe("body part selection (RFC 8621 §4.1.4)", () => {
  it("picks alternative parts and orders them", () => {
    const parsed = structureToBodyParts(
      {
        type: "multipart/alternative",
        part: "1",
        childNodes: [
          { type: "text/plain", part: "1.1", size: 10 },
          { type: "text/html", part: "1.2", size: 20 },
        ],
      } as never,
      (p) => (p ? `blob:${p}` : "blob:root"),
    );
    const sel = selectBodies(parsed);
    expect(sel.textBody.map((p) => p.partId)).toEqual(["1.1"]);
    expect(sel.htmlBody.map((p) => p.partId)).toEqual(["1.2"]);
    expect(sel.attachments).toEqual([]);
    expect(sel.hasAttachment).toBe(false);
  });

  it("treats non-text leaves as attachments", () => {
    const parsed = structureToBodyParts(
      {
        type: "multipart/mixed",
        part: "1",
        childNodes: [
          { type: "text/plain", part: "1.1", size: 10 },
          {
            type: "application/pdf",
            part: "1.2",
            size: 999,
            disposition: "attachment",
            dispositionParameters: { filename: "x.pdf" },
          },
        ],
      } as never,
      (p) => (p ? `blob:${p}` : "blob:root"),
    );
    const sel = selectBodies(parsed);
    expect(sel.attachments.length).toBe(1);
    expect(sel.attachments[0]!.name).toBe("x.pdf");
    expect(sel.hasAttachment).toBe(true);
  });
});

describe("attachment names in RFC 2231 form", () => {
  const named = (dispositionParameters: Record<string, string>, parameters?: Record<string, string>) =>
    selectBodies(
      structureToBodyParts(
        {
          type: "multipart/mixed",
          part: "1",
          childNodes: [
            { type: "text/plain", part: "1.1", size: 10 },
            { type: "image/png", part: "1.2", size: 99, disposition: "attachment", dispositionParameters, parameters },
          ],
        } as never,
        (p) => (p ? `blob:${p}` : "blob:root"),
      ),
    ).attachments[0]!.name;

  it("decodes a value imapflow left encoded because its charset is in upper case", () => {
    expect(named({ filename: "UTF-8''%D0%9D%D0%B0%D0%BA%D0%BB%D0%B0%D0%B4%D0%BD%D0%B0%D1%8F_%28VG1210%29.png" })).toBe(
      "Накладная_(VG1210).png",
    );
    expect(named({}, { name: "UTF-8'ru'%D0%A1%D1%87%D1%91%D1%82.pdf" })).toBe("Счёт.pdf");
  });

  it("decodes escapes in either case, an escaped percent sign once", () => {
    expect(named({ filename: "utf-8''%d0%a1%D1%87%D1%91%D1%82_100%25.pdf" })).toBe("Счёт_100%.pdf");
  });

  it("leaves names that only look like one", () => {
    expect(named({ filename: "Накладная.png" })).toBe("Накладная.png");
    expect(named({ filename: "UTF-8''report(1).pdf" })).toBe("UTF-8''report(1).pdf");
    expect(named({ filename: "UTF-8''plain.pdf" })).toBe("UTF-8''plain.pdf");
    expect(named({ filename: "UTF-8''%D0.txt" })).toBe("UTF-8''%D0.txt");
    expect(named({ filename: "UTF-8''%ZZ%41.txt" })).toBe("UTF-8''%ZZ%41.txt");
    expect(named({ filename: "windows-1251''%D1%F7.pdf" })).toBe("windows-1251''%D1%F7.pdf");
    expect(named({ filename: "it's'done.txt" })).toBe("it's'done.txt");
  });
});
