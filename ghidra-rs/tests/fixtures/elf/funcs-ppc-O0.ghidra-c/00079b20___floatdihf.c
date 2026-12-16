
u16 __floatdihf(i64 a)

{
  uint uVar1;
  ushort uVar2;
  ulonglong in_r3;
  uint uVar3;
  ushort uVar4;
  ulonglong in_r4;
  ulonglong uVar5;
  longlong lVar6;
  uint uVar7;
  uint uVar8;
  int iVar10;
  ulonglong uVar9;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u64 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u7 exp@[???] */
  if (in_r4 == 0 && in_r3 == 0) {
    return 0;
  }
  uVar3 = (uint)in_r3;
  uVar5 = (ulonglong)((int)uVar3 >> 0x1f);
  uVar8 = (int)(in_r4 ^ uVar5) - ((int)uVar3 >> 0x1f);
  lVar6 = (in_r3 ^ uVar5) - (uVar5 + ((in_r4 ^ uVar5) < uVar5));
  uVar7 = (uint)lVar6;
  if (lVar6 == 0) {
    uVar5 = LZCOUNT(uVar8) + 0x20;
    uVar9 = uVar5 ^ 0x3f;
    iVar10 = (int)uVar9;
  }
  else {
    uVar5 = LZCOUNT(uVar7);
    uVar9 = uVar5 ^ 0x3f;
    iVar10 = (int)uVar9;
  }
  uVar2 = (short)(in_r3 >> 0x10) >> 0xf;
  if (uVar9 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar4 = (ushort)(uVar8 << (10U - iVar10 & 0xf)) ^ 0x400;
  }
  else {
                    /* Unresolved local var: u6 shift_amt@[???] */
    if ((in_r4 & 0xffffffff) == 0) {
      uVar3 = 0x40 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    }
    else {
      uVar3 = 0x20 - (int)LZCOUNT((uint)in_r4 - 1 & ~(uint)in_r4);
    }
    if (0xf < uVar9) {
      return uVar2 & 0x8000 | 0x7c00;
    }
    uVar1 = 0x34U - (int)uVar5 & 0x3f;
    uVar4 = (ushort)((((ulonglong)
                       (uVar8 >> uVar1 | uVar7 << (0x20 - uVar1 & 0x3f) |
                       uVar7 >> (uVar1 - 0x20 & 0x3f)) ^ 0x800) + 1 & 0xffffffff) >> 1) & 0x7fff &
            ~(ushort)(uVar3 == uVar1);
  }
  return uVar4 + (short)((0x4e - uVar5 & 0xffffffff) << 10) | uVar2 & 0x8000;
}

