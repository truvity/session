/* Draws the ```mermaid blocks. Mermaid is served by the site itself (hack/site.sh puts it there) and is loaded only on a page that
   has a diagram. A diagram is drawn again when the reader switches between light and dark. */
(function () {
  var base = document.currentScript.src.replace(/[^/]*$/, "");
  var diagrams = [];
  var drawn = 0;

  function theme() {
    return document.body.getAttribute("data-md-color-scheme") === "slate" ? "dark" : "default";
  }

  function draw() {
    window.mermaid.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: theme(),
      themeVariables: { fontSize: "14px" },
      flowchart: { useMaxWidth: false, nodeSpacing: 24, rankSpacing: 44, padding: 10 },
      sequence: { useMaxWidth: false, wrap: true, width: 110, actorMargin: 24, messageMargin: 32 }
    });
    diagrams.forEach(function (d) {
      window.mermaid.render("diagram-" + drawn++, d.source).then(function (result) {
        d.box.innerHTML = result.svg;
      }).catch(function (err) {
        d.box.classList.add("diagram-failed");
        d.box.textContent = d.source;
        console.error("diagram", err);
      });
    });
  }

  function start() {
    document.querySelectorAll("pre.diagram-source").forEach(function (pre) {
      var box = document.createElement("div");
      box.className = "diagram";
      box.tabIndex = 0;
      box.setAttribute("role", "group");
      box.setAttribute("aria-label", "Diagram");
      diagrams.push({ box: box, source: pre.textContent });
      pre.replaceWith(box);
    });
    if (!diagrams.length) return;
    var script = document.createElement("script");
    script.src = base + "mermaid.min.js";
    script.onload = function () {
      draw();
      var last = theme();
      new MutationObserver(function () {
        if (theme() !== last) { last = theme(); draw(); }
      }).observe(document.body, { attributes: true, attributeFilter: ["data-md-color-scheme"] });
    };
    document.head.appendChild(script);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
