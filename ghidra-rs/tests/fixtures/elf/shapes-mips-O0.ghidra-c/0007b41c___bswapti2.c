
u128 * __bswapti2(u128 *__return_storage_ptr__,u128 a)

{
  return (u128 *)((((a._4_4_ >> 0x10) << 0x18 | (a._4_4_ >> 0x18) << 0x10) >> 0x10) +
                 ((a._4_4_ & 0xff) << 8 | a._4_4_ >> 8 & 0xff) * 0x10000);
}

