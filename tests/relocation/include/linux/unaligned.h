/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RELOCATION_TEST_UNALIGNED_H
#define RELOCATION_TEST_UNALIGNED_H
#include <linux/kernel.h>
static inline u32 get_unaligned_le32(const void *place)
{
	const unsigned char *p = (const unsigned char *)place;
	return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}
static inline void test_put_le(u64 value, void *place, unsigned int width)
{
	unsigned char *p = (unsigned char *)place;
	unsigned int i;
	for (i = 0; i < width; i++)
		p[i] = (unsigned char)(value >> (8 * i));
}
static inline void put_unaligned_le16(u16 value, void *place)
{
	test_put_le(value, place, 2);
}
static inline void put_unaligned_le32(u32 value, void *place)
{
	test_put_le(value, place, 4);
}
static inline void put_unaligned_le64(u64 value, void *place)
{
	test_put_le(value, place, 8);
}
#endif
