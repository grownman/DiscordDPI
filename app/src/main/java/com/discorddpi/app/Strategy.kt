package com.discorddpi.app

/** Discord'a giden ilk TLS ClientHello paketine uygulanan yöntem. */
enum class Strategy(val key: String, val labelRes: Int) {
    NONE("none", R.string.st_none),
    SPLIT_HEAD("head", R.string.st_head),
    SPLIT_SNI("sni", R.string.st_sni),
    TLSREC_SNI("tlsrec", R.string.st_tlsrec);

    companion object {
        const val AUTO = "auto"

        fun fromKey(k: String?): Strategy? = values().firstOrNull { it.key == k }

        /** En az müdahaleden en çoğa doğru. Otomatik mod ilk çalışanı seçer. */
        val probeOrder: List<Strategy> = listOf(NONE, SPLIT_HEAD, SPLIT_SNI, TLSREC_SNI)
    }
}
