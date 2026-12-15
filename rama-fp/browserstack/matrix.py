"""BrowserStack collection targets, independent of session execution."""

ENTRYPOINTS = (
    ("http://h1.fp.ramaproxy.org/", "h1"),
    ("https://h1.fp.ramaproxy.org/", "h1"),
    ("https://h2.fp.ramaproxy.org/", "h2"),
    ("https://h3.fp.ramaproxy.org/", "h3"),
    ("http://fp.ramaproxy.org/", None),
    ("https://fp.ramaproxy.org/", None),
)

desktop_permutations = [
    ["latest", "latest-1", "latest-2"],
    ["Chrome", "Edge", "Firefox", "Safari"],
    (
        [["Windows", v] for v in ["10", "11"]]
        + [
            ["OS X", v]
            for v in ["Ventura", "Sonoma", "Sequoia", "Tahoe", "Golden Gate"]
        ]
    ),
]

# The iPhone 17e (iOS 26) is left out: its sessions failed to start or stalled in every
# run, while the other iOS 26 devices cover the same Safari.
mobile_configs = [
    ("Samsung Galaxy S26 Ultra", "16.0", "chrome"),
    ("Samsung Galaxy S26", "16.0", "chrome"),
    ("Samsung Galaxy S24", "16.0", "chrome"),
    ("Samsung Galaxy Tab S11", "16.0", "chrome"),
    ("Samsung Galaxy S25 Ultra", "15.0", "chrome"),
    ("Samsung Galaxy S25", "15.0", "chrome"),
    ("Samsung Galaxy Tab S10 Plus", "15.0", "chrome"),
    ("Samsung Galaxy S24 Ultra", "14.0", "chrome"),
    ("Samsung Galaxy S24", "14.0", "chrome"),
    ("Samsung Galaxy Tab A9 Plus", "14.0", "chrome"),
    ("Samsung Galaxy S23 Ultra", "13.0", "chrome"),
    ("Samsung Galaxy S23", "13.0", "chrome"),
    ("Samsung Galaxy S22 Ultra", "12.0", "chrome"),
    ("Samsung Galaxy S22 Plus", "12.0", "chrome"),
    ("Samsung Galaxy S22", "12.0", "chrome"),
    ("Samsung Galaxy Tab S8", "12.0", "chrome"),
    ("Google Pixel 11 Pro XL", "17.0", "chrome"),
    ("Google Pixel 11 Pro", "17.0", "chrome"),
    ("Google Pixel 11", "17.0", "chrome"),
    ("Google Pixel 9", "17.0", "chrome"),
    ("Google Pixel 10 Pro XL", "16.0", "chrome"),
    ("Google Pixel 10 Pro", "16.0", "chrome"),
    ("Google Pixel 10", "16.0", "chrome"),
    ("Google Pixel 9", "16.0", "chrome"),
    ("Google Pixel 9 Pro XL", "15.0", "chrome"),
    ("Google Pixel 9 Pro", "15.0", "chrome"),
    ("Google Pixel 9", "15.0", "chrome"),
    ("Google Pixel 8 Pro", "14.0", "chrome"),
    ("Google Pixel 8", "14.0", "chrome"),
    ("Google Pixel 7 Pro", "13.0", "chrome"),
    ("Google Pixel 7", "13.0", "chrome"),
    ("Google Pixel 6", "12.0", "chrome"),
    ("OnePlus 11R", "13.0", "chrome"),
    ("OnePlus 12R", "14.0", "chrome"),
    ("Google Pixel 10", "16.0", "firefox"),
    ("Google Pixel 9", "15.0", "firefox"),
    ("Samsung Galaxy S24", "14.0", "firefox"),
    ("iPhone 18 Pro Max", "27", "safari"),
    ("iPhone 18 Pro", "27", "safari"),
    ("iPhone 16 Pro Max", "27", "safari"),
    ("iPhone 15 Pro", "27", "safari"),
    ("iPhone 15", "27", "safari"),
    ("iPhone Air", "26", "safari"),
    ("iPhone 17 Pro Max", "26", "safari"),
    ("iPhone 17 Pro", "26", "safari"),
    ("iPhone 17", "26", "safari"),
    ("iPhone 15 Pro Max", "26", "safari"),
    ("iPhone 15", "26", "safari"),
    ("iPhone 14 Pro", "26", "safari"),
    ("iPhone 14", "26", "safari"),
    ("iPhone 16e", "18", "safari"),
    ("iPhone 16 Pro Max", "18", "safari"),
    ("iPhone 16 Pro", "18", "safari"),
    ("iPhone 16 Plus", "18", "safari"),
    ("iPhone 16", "18", "safari"),
    ("iPhone 15 Pro Max", "17", "safari"),
    ("iPhone 15 Pro", "17", "safari"),
    ("iPhone 15 Plus", "17", "safari"),
    ("iPhone 15", "17", "safari"),
    ("iPhone 14 Pro Max", "16", "safari"),
    ("iPhone 14 Pro", "16", "safari"),
    ("iPhone 14 Plus", "16", "safari"),
    ("iPhone 14", "16", "safari"),
]
