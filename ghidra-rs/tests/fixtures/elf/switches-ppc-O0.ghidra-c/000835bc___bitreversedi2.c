
u64 __bitreversedi2(u64 a)

{
  ulonglong in_r3;
  ulonglong uVar1;
  ulonglong in_r4;
  ulonglong uVar2;
  
                    /* Unresolved local var: u64 t@[???] */
  uVar2 = (in_r4 & 0xffffffff) >> 1 & 0x55555555 | (in_r4 & 0x55555555) << 1;
  uVar1 = (in_r3 & 0xffffffff) >> 1 & 0x55555555 | (in_r3 & 0x55555555) << 1;
  uVar2 = uVar2 >> 2 & 0x33333333 | (uVar2 & 0x33333333) << 2;
  uVar1 = uVar1 >> 2 & 0x33333333 | (uVar1 & 0x33333333) << 2;
  uVar2 = uVar2 >> 4 & 0xf0f0f0f | (uVar2 & 0xf0f0f0f) << 4;
  uVar1 = uVar1 >> 4 & 0xf0f0f0f | (uVar1 & 0xf0f0f0f) << 4;
  return CONCAT44((int)(uVar2 >> 0x18 |
                       (uVar2 & 0xff00) << 8 | (uVar2 << 0x18 | uVar2 >> 8) & 0xff00ff00),
                  (int)(uVar1 >> 0x18 |
                       (uVar1 & 0xff00) << 8 | (uVar1 << 0x18 | uVar1 >> 8) & 0xff00ff00));
}

