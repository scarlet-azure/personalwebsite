(function () {
    "use strict";

    function updateThemeIcon() {
        const icon = document.getElementById("theme-icon");
        if (!icon) return;
        const isLight = document.documentElement.getAttribute("data-theme") === "light";
        icon.className = isLight ? "fas fa-sun text-xs text-amber-500" : "fas fa-moon text-xs";
    }

    function toggleTheme() {
        const currentTheme = document.documentElement.getAttribute("data-theme");
        const newTheme = currentTheme === "light" ? "dark" : "light";
        document.documentElement.setAttribute("data-theme", newTheme);
        try {
            localStorage.setItem("theme", newTheme);
        } catch (e) {}
        updateThemeIcon();
        if (typeof window.onThemeChanged === "function") {
            window.onThemeChanged(newTheme);
        }
    }

    function scrollToTop() {
        window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function initBackToTop() {
        const btn = document.getElementById("back-to-top");
        if (!btn) return;
        const threshold = Number(btn.getAttribute("data-scroll-threshold") || "350");
        window.addEventListener(
            "scroll",
            function () {
                if (window.scrollY > threshold) {
                    btn.classList.remove("opacity-0", "translate-y-10", "pointer-events-none");
                    btn.classList.add("opacity-100", "translate-y-0", "pointer-events-auto");
                } else {
                    btn.classList.remove("opacity-100", "translate-y-0", "pointer-events-auto");
                    btn.classList.add("opacity-0", "translate-y-10", "pointer-events-none");
                }
            },
            { passive: true }
        );
    }

    window.toggleTheme = toggleTheme;
    window.scrollToTop = scrollToTop;
    window.updateThemeIcon = updateThemeIcon;

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () {
            updateThemeIcon();
            initBackToTop();
        });
    } else {
        updateThemeIcon();
        initBackToTop();
    }
})();
