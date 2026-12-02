/* All three ML-KEM levels of mlkem-native (multilevel monolithic build,
 * after examples/monolithic_build_multilevel of mlkem-native v2.1.0). */
#if !defined(KIRA_MLKEM_ALL_H)
#define KIRA_MLKEM_ALL_H

#if !defined(MLK_CONFIG_FILE)
#define MLK_CONFIG_FILE "kira_mlkem_config.h"
#endif

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#endif
