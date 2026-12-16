
u16 __floatuntihf(u128 *a)

{
  undefined4 in_register_00000018;
  longlong lVar1;
  ushort uVar2;
  ulonglong in_r4;
  uint uVar3;
  ulonglong in_r5;
  ulonglong in_r6;
  uint uVar4;
  ulonglong uVar5;
  longlong lVar6;
  ulonglong uVar7;
  uint uVar8;
  int iVar9;
  int local_10 [4];
  
  lVar1 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && lVar1 == 0)) {
    return 0;
  }
  uVar3 = (uint)in_r4;
  uVar8 = (uint)in_r5;
  uVar4 = (uint)in_r6;
  if (a == (u128 *)0x0) {
    uVar5 = LZCOUNT(uVar3) + 0x20;
    if ((in_r5 & 0xffffffff) != 0) goto LAB_00078c28;
LAB_00078c58:
    lVar6 = LZCOUNT(uVar4) + 0x20;
    if (in_r4 == 0 && lVar1 == 0) goto LAB_00078c68;
  }
  else {
    uVar5 = LZCOUNT(a);
    if ((in_r5 & 0xffffffff) == 0) goto LAB_00078c58;
LAB_00078c28:
    lVar6 = LZCOUNT(uVar8);
    if (in_r4 == 0 && lVar1 == 0) {
LAB_00078c68:
      uVar5 = lVar6 + 0x40;
    }
  }
  uVar7 = uVar5 ^ 0x7f;
  if (uVar7 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar2 = (ushort)(uVar4 << (10U - (int)uVar7 & 0xf)) ^ 0x400;
    goto LAB_00078d78;
  }
  if ((in_r6 & 0xffffffff) == 0) {
    uVar8 = 0x40 - (int)LZCOUNT(uVar8 - 1 & ~uVar8);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_00078cac;
LAB_00078ce0:
    iVar9 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00078cf8;
  }
  else {
    uVar8 = 0x20 - (int)LZCOUNT(uVar4 - 1 & ~uVar4);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_00078ce0;
LAB_00078cac:
    iVar9 = 0x20 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00078cf8:
      uVar8 = iVar9 + 0x40;
    }
  }
  if (0xf < uVar7) {
    return 0x7c00;
  }
  iVar9 = -((uint)((0x74 - uVar5 & 0xffffffff) >> 3) & 0xc);
  uVar3 = (uint)(0x74 - uVar5);
  uVar4 = uVar3 & 0x1f;
  uVar2 = (ushort)((((ulonglong)
                     (*(int *)((int)local_10 + iVar9) << (0x20 - uVar4 & 0x3f) |
                     *(uint *)((int)local_10 + iVar9 + 4) >> uVar4) ^ 0x800) + 1 & 0xffffffff) >> 1)
          & 0x7fff & ~(ushort)(uVar8 == (uVar3 & 0x7f));
LAB_00078d78:
  return uVar2 + (short)((-uVar5 - 0x72 & 0xffffffff) << 10);
}

