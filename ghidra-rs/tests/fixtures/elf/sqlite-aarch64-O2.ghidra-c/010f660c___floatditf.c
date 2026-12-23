
f128 __floatditf(i64 a)

{
  ulong uVar1;
  ulong uVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  bool bVar5;
  ulong uVar6;
  
                    /* Unresolved local var: f128 inf@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u7 exp@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u128 sign_bit@[???] */
  if (a == 0) {
    return (f128)ZEXT816(0);
  }
  uVar1 = -a;
  if (-1 < a) {
    uVar1 = a;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  uVar3 = (uint)LZCOUNT(uVar1) ^ 0x3f;
  uVar6 = uVar1 << ((ulong)(0x70 - uVar3) & 0x3f);
  bVar5 = (0x70 - uVar3 & 0x40) == 0;
  uVar2 = uVar6;
  if (bVar5) {
    uVar2 = (uVar1 >> 1) >> ((ulong)(uVar3 - 0x71) & 0x3f);
  }
  uVar1 = 0;
  if (bVar5) {
    uVar1 = uVar6;
  }
  auVar4._8_8_ = (uVar2 ^ 0x1000000000000) + ((ulong)uVar3 << 0x30) + 0x3fff000000000000 |
                 a & 0x8000000000000000U;
  auVar4._0_8_ = uVar1;
  return (f128)auVar4;
}

