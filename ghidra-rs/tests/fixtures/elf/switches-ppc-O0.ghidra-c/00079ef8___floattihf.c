
u16 __floattihf(i128 *a)

{
  bool bVar1;
  uint uVar2;
  ushort uVar3;
  undefined4 in_register_00000018;
  uint uVar4;
  ushort uVar5;
  ulonglong in_r4;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  longlong lVar11;
  longlong lVar12;
  longlong lVar13;
  uint uVar14;
  int local_10 [4];
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && CONCAT44(in_register_00000018,a) == 0)) {
    return 0;
  }
  uVar8 = (ulonglong)((int)a >> 0x1f);
  uVar6 = in_r6 ^ uVar8;
  uVar9 = in_r5 ^ uVar8;
  iVar7 = (int)uVar6 - ((int)a >> 0x1f);
  uVar10 = in_r4 ^ uVar8;
  bVar1 = uVar9 - uVar8 < (ulonglong)(uVar6 < uVar8);
  uVar6 = uVar9 - (uVar8 + (uVar6 < uVar8));
  lVar11 = uVar10 - (uVar8 + (uVar9 < uVar8 || bVar1));
  lVar12 = (CONCAT44(in_register_00000018,a) ^ uVar8) -
           (uVar8 + (uVar10 < uVar8 || uVar10 - uVar8 < (ulonglong)(uVar9 < uVar8 || bVar1)));
  if (lVar12 == 0) {
    uVar8 = LZCOUNT((int)lVar11) + 0x20;
    if ((uVar6 & 0xffffffff) != 0) goto LAB_00079f50;
LAB_00079f74:
    lVar13 = LZCOUNT(iVar7) + 0x20;
    if (lVar11 == 0 && lVar12 == 0) goto LAB_00079f84;
  }
  else {
    uVar8 = LZCOUNT((int)lVar12);
    if ((uVar6 & 0xffffffff) == 0) goto LAB_00079f74;
LAB_00079f50:
    lVar13 = LZCOUNT((int)uVar6);
    if (lVar11 == 0 && lVar12 == 0) {
LAB_00079f84:
      uVar8 = lVar13 + 0x40;
    }
  }
  uVar6 = uVar8 ^ 0x7f;
  uVar3 = (ushort)((int)a >> 0x1f) & 0x8000;
  if (uVar6 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar5 = (ushort)(iVar7 << (10U - (int)uVar6 & 0xf)) ^ 0x400;
    goto LAB_0007a09c;
  }
  if ((in_r6 & 0xffffffff) == 0) {
    uVar14 = 0x40 - (int)LZCOUNT((uint)in_r5 - 1 & ~(uint)in_r5);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_00079fcc;
LAB_0007a000:
    iVar7 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_0007a018;
  }
  else {
    uVar14 = 0x20 - (int)LZCOUNT((uint)in_r6 - 1 & ~(uint)in_r6);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_0007a000;
LAB_00079fcc:
    iVar7 = 0x20 - (int)LZCOUNT((uint)in_r4 - 1 & ~(uint)in_r4);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_0007a018:
      uVar14 = iVar7 + 0x40;
    }
  }
  if (0xf < uVar6) {
    return uVar3 | 0x7c00;
  }
  iVar7 = -((uint)((0x74 - uVar8 & 0xffffffff) >> 3) & 0xc);
  uVar2 = (uint)(0x74 - uVar8);
  uVar4 = uVar2 & 0x1f;
  uVar5 = (ushort)((((ulonglong)
                     (*(int *)((int)local_10 + iVar7) << (0x20 - uVar4 & 0x3f) |
                     *(uint *)((int)local_10 + iVar7 + 4) >> uVar4) ^ 0x800) + 1 & 0xffffffff) >> 1)
          & 0x7fff & ~(ushort)(uVar14 == (uVar2 & 0x7f));
LAB_0007a09c:
  return uVar5 + (-0x72 - (short)uVar8) * 0x400 | uVar3;
}

