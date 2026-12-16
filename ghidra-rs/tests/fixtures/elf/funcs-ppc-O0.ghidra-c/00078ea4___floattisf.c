
f32 __floattisf(i128 *a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  undefined4 in_register_00000018;
  ulonglong in_r4;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar4;
  ulonglong uVar5;
  int iVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  longlong lVar10;
  longlong lVar11;
  uint uVar12;
  int local_10 [4];
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && CONCAT44(in_register_00000018,a) == 0)) {
    return 9.18355e-41;
  }
  uVar4 = (ulonglong)((int)a >> 0x1f);
  uVar5 = in_r6 ^ uVar4;
  uVar8 = in_r5 ^ uVar4;
  iVar6 = (int)uVar5 - ((int)a >> 0x1f);
  uVar9 = in_r4 ^ uVar4;
  bVar1 = uVar8 - uVar4 < (ulonglong)(uVar5 < uVar4);
  uVar5 = uVar8 - (uVar4 + (uVar5 < uVar4));
  lVar10 = uVar9 - (uVar4 + (uVar8 < uVar4 || bVar1));
  lVar11 = (CONCAT44(in_register_00000018,a) ^ uVar4) -
           (uVar4 + (uVar9 < uVar4 || uVar9 - uVar4 < (ulonglong)(uVar8 < uVar4 || bVar1)));
  if (lVar11 == 0) {
    uVar4 = LZCOUNT((int)lVar10) + 0x20;
    if ((uVar5 & 0xffffffff) == 0) goto LAB_00078f30;
LAB_00078efc:
    lVar7 = LZCOUNT((int)uVar5);
    if (lVar10 == 0 && lVar11 == 0) goto LAB_00078f40;
  }
  else {
    uVar4 = LZCOUNT((int)lVar11);
    if ((uVar5 & 0xffffffff) != 0) goto LAB_00078efc;
LAB_00078f30:
    lVar7 = LZCOUNT(iVar6) + 0x20;
    if (lVar10 == 0 && lVar11 == 0) {
LAB_00078f40:
      uVar4 = lVar7 + 0x40;
    }
  }
  if ((uVar4 ^ 0x7f) < 0x18) {
    uVar12 = iVar6 << (0x17U - (int)(uVar4 ^ 0x7f) & 0x3f) ^ 0x800000;
    goto LAB_00079048;
  }
                    /* Unresolved local var: bool exact_tie@[???] */
  if ((in_r6 & 0xffffffff) == 0) {
    uVar12 = 0x40 - (int)LZCOUNT((uint)in_r5 - 1 & ~(uint)in_r5);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_00078fbc;
LAB_00078f88:
    iVar6 = 0x20 - (int)LZCOUNT((uint)in_r4 - 1 & ~(uint)in_r4);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00078fd4;
  }
  else {
    uVar12 = 0x20 - (int)LZCOUNT((uint)in_r6 - 1 & ~(uint)in_r6);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_00078f88;
LAB_00078fbc:
    iVar6 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00078fd4:
      uVar12 = iVar6 + 0x40;
    }
  }
  uVar2 = (uint)(0x67 - uVar4);
  iVar6 = -((uint)((0x67 - uVar4 & 0xffffffff) >> 3) & 0xc);
  uVar3 = uVar2 & 0x1f;
  uVar12 = (uint)((((ulonglong)
                    (*(int *)((int)local_10 + iVar6) << (0x20 - uVar3 & 0x3f) |
                    *(uint *)((int)local_10 + iVar6 + 4) >> uVar3) ^ 0x1000000) + 1 & 0xffffffff) >>
                 1) & ~(uint)(uVar12 == (uVar2 & 0x7f));
LAB_00079048:
  return (f32)(uVar12 + ((uint)((-uVar4 - 2 & 0xffffffff) << 0x17) & 0x7f800000) |
              (uint)a & 0x80000000);
}

