/*
 * entropy_hardware.cpp
 *
 * Random number source for mbedTLS using CoreN2G's random32() TRNG driver.
 * Implements mbedtls_psa_external_get_random() as required by MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG,
 * so PSA and TLS take their random numbers straight from the TRNG instead of a CTR_DRBG.
 *
 * The SAME70 and SAME5x MCUs have a True Random Number Generator (TRNG)
 * peripheral. CoreN2G's random32() provides 32 bits of hardware randomness
 * per call, initialized at startup by RandomInit() in CoreInit().
 */

#include <cstring>
#include <Core.h>
#include <psa/crypto.h>

extern "C" psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                                       uint8_t *output, size_t output_size, size_t *output_length)
{
	(void)context;

	size_t pos = 0;
	while (pos < output_size)
	{
		const uint32_t val = random32();
		const size_t remaining = output_size - pos;
		const size_t chunk = (remaining < sizeof(val)) ? remaining : sizeof(val);
		memcpy(output + pos, &val, chunk);
		pos += chunk;
	}

	*output_length = output_size;
	return PSA_SUCCESS;
}
