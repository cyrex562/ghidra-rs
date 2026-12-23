
u128 * __bitreverseti2(u128 *__return_storage_ptr__,u128 *a)

{
  ulonglong in_r6;
  ulonglong uVar1;
  
                    /* Unresolved local var: u128 t@[???] */
  uVar1 = (in_r6 & 0xffffffff) >> 1 & 0x55555555 | (in_r6 & 0x55555555) << 1;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  return (u128 *)((uint)(uVar1 << 8) & 0xff0000 |
                 (uint)(uVar1 << 0x18) | (uint)(uVar1 >> 8) & 0xff00ff00);
}

