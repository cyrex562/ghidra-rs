
f64 __floattidf(i128 *a)

{
  bool bVar1;
  uint uVar2;
  longlong lVar3;
  undefined4 in_register_00000018;
  int iVar4;
  ulonglong in_r4;
  uint uVar5;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  uint uVar13;
  int local_14 [5];
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u8 exp@[???] */
  uVar5 = (uint)in_r4;
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && CONCAT44(in_register_00000018,a) == 0)) {
    return (f64)CONCAT44(0x10000,uVar5);
  }
  uVar6 = (ulonglong)((int)a >> 0x1f);
  uVar8 = in_r6 ^ uVar6;
  uVar10 = in_r5 ^ uVar6;
  uVar9 = (int)uVar8 - ((int)a >> 0x1f);
  uVar11 = in_r4 ^ uVar6;
  bVar1 = uVar10 - uVar6 < (ulonglong)(uVar8 < uVar6);
  uVar8 = uVar10 - (uVar6 + (uVar8 < uVar6));
  lVar12 = uVar11 - (uVar6 + (uVar10 < uVar6 || bVar1));
  lVar3 = (CONCAT44(in_register_00000018,a) ^ uVar6) -
          (uVar6 + (uVar11 < uVar6 || uVar11 - uVar6 < (ulonglong)(uVar10 < uVar6 || bVar1)));
  if (lVar3 == 0) {
    uVar6 = LZCOUNT((int)lVar12) + 0x20;
    if ((uVar8 & 0xffffffff) == 0) goto LAB_000788d0;
LAB_0007889c:
    lVar7 = LZCOUNT((int)uVar8);
    if (lVar12 == 0 && lVar3 == 0) goto LAB_000788e0;
  }
  else {
    uVar6 = LZCOUNT((int)lVar3);
    if ((uVar8 & 0xffffffff) != 0) goto LAB_0007889c;
LAB_000788d0:
    lVar7 = LZCOUNT(uVar9) + 0x20;
    if (lVar12 == 0 && lVar3 == 0) {
LAB_000788e0:
      uVar6 = lVar7 + 0x40;
    }
  }
  uVar10 = uVar6 ^ 0x7f;
  if (uVar10 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar13 = 0x34U - (int)uVar10 & 0x3f;
    uVar5 = uVar9 << uVar13;
    uVar9 = ((int)uVar8 << uVar13 | uVar9 >> (0x20 - uVar13 & 0x3f) |
            uVar9 << (uVar13 - 0x20 & 0x3f)) ^ 0x100000;
    goto LAB_00078a20;
  }
                    /* Unresolved local var: bool exact_tie@[???] */
  if ((in_r6 & 0xffffffff) == 0) {
    uVar13 = 0x40 - (int)LZCOUNT((uint)in_r5 - 1 & ~(uint)in_r5);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_00078978;
LAB_00078944:
    iVar4 = 0x20 - (int)LZCOUNT(uVar5 - 1 & ~uVar5);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00078990;
  }
  else {
    uVar13 = 0x20 - (int)LZCOUNT((uint)in_r6 - 1 & ~(uint)in_r6);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_00078944;
LAB_00078978:
    iVar4 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00078990:
      uVar13 = iVar4 + 0x40;
    }
  }
  uVar2 = (uint)(0x4a - uVar6);
  iVar4 = -((uint)((0x4a - uVar6 & 0xffffffff) >> 3) & 0xc);
  uVar9 = uVar2 & 0x1f;
  uVar5 = *(uint *)((int)local_14 + iVar4 + 4);
  uVar6 = (ulonglong)
          (uVar5 << (0x20 - uVar9 & 0x3f) | *(uint *)((int)local_14 + iVar4 + 8) >> uVar9);
  uVar5 = ((*(int *)((int)local_14 + iVar4) << (0x20 - uVar9 & 0x3f) | uVar5 >> uVar9) ^ 0x200000) +
          (uint)(0xfffffffffffffffe < uVar6);
  uVar9 = uVar5 >> 1;
  uVar5 = (uVar5 * -0x80000000 | (uint)((uVar6 + 1 & 0xffffffff) >> 1)) &
          ~(uint)(uVar13 == (uVar2 & 0x7f));
LAB_00078a20:
  return (f64)CONCAT44((int)(uVar10 << 0x14) + uVar9 + 0x3ff00000 | (uint)a & 0x80000000,uVar5);
}

