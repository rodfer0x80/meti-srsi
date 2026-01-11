idf_component_register(SRCS "main.c"
                    INCLUDE_DIRS "."
                    REQUIRES esp_timer esp-tls mbedtls nvs_flash esp_wifi esp_event lwip esp_hw_support esp_system)
