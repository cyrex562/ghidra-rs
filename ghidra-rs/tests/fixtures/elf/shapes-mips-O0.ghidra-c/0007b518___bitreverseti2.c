
u128 * __bitreverseti2(u128 *__return_storage_ptr__,u128 a)

{
  uint uVar1;
  
                    /* Unresolved local var: u128 t@[???] */
  uVar1 = (((a._4_4_ >> 0x10) << 0x18 | (a._4_4_ >> 0x18) << 0x10) >> 0x10) +
          ((a._4_4_ & 0xff) << 8 | a._4_4_ >> 8 & 0xff) * 0x10000;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  return (u128 *)(uVar1 >> 1 & 0x55555555 | (uVar1 & 0x55555555) << 1);
}

