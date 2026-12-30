/* What the theme's page lacks for a keyboard and a screen reader: the buttons of the header that open the menu and the search are
   labels, with no name and no place in the order of the Tab key, and the menu does not say which page is the current one. */
(function () {
  function button(label, name) {
    var box = document.getElementById(label.htmlFor);
    if (!box) return;
    label.setAttribute("role", "button");
    label.setAttribute("aria-label", name);
    label.setAttribute("aria-expanded", box.checked);
    label.tabIndex = 0;
    box.addEventListener("change", function () {
      label.setAttribute("aria-expanded", box.checked);
      // The search is opened to type in it, with a key or with a finger.
      var field = label.htmlFor === "__search" && document.querySelector(".md-search__input");
      if (field && box.checked) field.focus();
    });
    label.addEventListener("keydown", function (e) {
      if (e.key !== "Enter" && e.key !== " ") return;
      e.preventDefault();
      e.stopPropagation();
      label.click();
    });
  }

  function start() {
    var menu = document.querySelector('.md-header label[for="__drawer"]');
    var search = document.querySelector('.md-header label[for="__search"]');
    if (menu) button(menu, "Menu");
    if (search) button(search, "Search");

    document.addEventListener("keydown", function (e) {
      var box = document.getElementById("__drawer");
      if (e.key === "Escape" && box && box.checked) { box.click(); if (menu) menu.focus(); }
    });

    document.querySelectorAll(".md-nav--primary a.md-nav__link, a.md-tabs__link").forEach(function (a) {
      if (a.host === location.host && a.pathname === location.pathname && !a.hash) a.setAttribute("aria-current", "page");
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
