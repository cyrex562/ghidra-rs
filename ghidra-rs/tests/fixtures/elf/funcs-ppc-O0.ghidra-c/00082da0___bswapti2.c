
u128 * __bswapti2(u128 *__return_storage_ptr__,u128 *a)

{
  ulonglong in_r6;
  
  return (u128 *)((uint)((in_r6 & 0xffffffff) << 0x18) |
                 (uint)(in_r6 >> 8) & 0xff00 |
                 (uint)((in_r6 & 0xffffffff) << 8) & 0xff00ff | (uint)(in_r6 >> 0x18) & 0xff);
}

