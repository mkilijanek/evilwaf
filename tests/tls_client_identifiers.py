"""client_identifier values accepted by the tls-client version in requirements.lock.

Checked in so the offline test stub enforces the same contract as the real
package instead of accepting anything. Update together with the tls-client pin
(see #81); the real-dependency CI job fails if this drifts from the library.
"""

SUPPORTED_CLIENT_IDENTIFIERS = frozenset(
    {
        "chrome_103", "chrome_104", "chrome_105", "chrome_106", "chrome_107",
        "chrome_108", "chrome_109", "chrome_110", "chrome_111", "chrome_112",
        "chrome_116", "chrome_116_PSK", "chrome_116_PSK_PQ", "chrome_117",
        "chrome_120",
        "confirmed_android", "confirmed_android_2", "confirmed_ios",
        "edge_117", "edge_120",
        "firefox_102", "firefox_104", "firefox_105", "firefox_106",
        "firefox_108", "firefox_110", "firefox_117", "firefox_120",
        "firefox_121",
        "mesh_android", "mesh_android_2", "mesh_ios", "mesh_ios_2",
        "mms_ios", "mms_ios_2", "mms_ios_3",
        "nike_android_mobile", "nike_ios_mobile",
        "okhttp4_android_7", "okhttp4_android_8", "okhttp4_android_9",
        "okhttp4_android_10", "okhttp4_android_11", "okhttp4_android_12",
        "okhttp4_android_13",
        "opera_89", "opera_90", "opera_91",
        "safari_15_6_1", "safari_16_0", "safari_16_5", "safari_17_0",
        "safari_ios_15_5", "safari_ios_15_6", "safari_ios_16_0",
        "zalando_android_mobile", "zalando_ios_mobile",
    }
)
