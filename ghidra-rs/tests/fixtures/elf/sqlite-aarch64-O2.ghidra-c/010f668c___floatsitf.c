
f128 __floatsitf(i32 a)

{
  uint uVar1;
  ulong uVar2;
  ulong uVar3;
  ulong uVar4;
  uint uVar5;
  undefined1 auVar6 [16];
  bool bVar7;
  ulong uVar8;
  
                    /* Unresolved local var: f128 inf@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return (f128)ZEXT816(0);
  }
  uVar1 = -a;
  if (-1 < a) {
    uVar1 = a;
  }
                    /* Unresolved local var: u7 shift_amt@[???] */
  uVar5 = (uint)LZCOUNT(uVar1) ^ 0x1f;
  uVar8 = (ulong)uVar1 << ((ulong)(0x70 - uVar5) & 0x3f);
  uVar2 = 0x8000000000000000;
  if (-1 < a) {
    uVar2 = 0;
  }
  bVar7 = (0x70 - uVar5 & 0x40) == 0;
  uVar3 = uVar8;
  if (bVar7) {
    uVar3 = (ulong)((uVar1 >> 1) >> ((ulong)(uVar5 - 0x71) & 0x3f));
  }
  uVar4 = 0;
  if (bVar7) {
    uVar4 = uVar8;
  }
  auVar6._8_8_ = (uVar3 ^ 0x1000000000000) + ((ulong)uVar5 << 0x30) + 0x3fff000000000000 | uVar2;
  auVar6._0_8_ = uVar4;
  return (f128)auVar6;
}

