
f64 __floatuntidf(u128 *a)

{
  undefined4 in_register_00000018;
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  ulonglong in_r4;
  uint uVar4;
  ulonglong in_r5;
  ulonglong in_r6;
  longlong lVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  int iVar9;
  int local_14 [5];
  
  lVar1 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u8 exp@[???] */
  uVar4 = (uint)in_r4;
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && lVar1 == 0)) {
    return (f64)CONCAT44(0x10000,uVar4);
  }
  uVar3 = (uint)in_r5;
  uVar8 = (uint)in_r6;
  if (a == (u128 *)0x0) {
    uVar7 = LZCOUNT(uVar4) + 0x20;
    if ((in_r5 & 0xffffffff) == 0) goto LAB_00076474;
LAB_00076444:
    lVar5 = LZCOUNT(uVar3);
    if (in_r4 == 0 && lVar1 == 0) goto LAB_00076484;
  }
  else {
    uVar7 = LZCOUNT(a);
    if ((in_r5 & 0xffffffff) != 0) goto LAB_00076444;
LAB_00076474:
    lVar5 = LZCOUNT(uVar8) + 0x20;
    if (in_r4 == 0 && lVar1 == 0) {
LAB_00076484:
      uVar7 = lVar5 + 0x40;
    }
  }
  uVar6 = uVar7 ^ 0x7f;
  if (uVar6 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar2 = 0x34U - (int)uVar6 & 0x3f;
    uVar4 = uVar8 << uVar2;
    uVar3 = (uVar3 << uVar2 | uVar8 >> (0x20 - uVar2 & 0x3f) | uVar8 << (uVar2 - 0x20 & 0x3f)) ^
            0x100000;
    goto LAB_000765c0;
  }
                    /* Unresolved local var: bool exact_tie@[???] */
  if ((in_r6 & 0xffffffff) == 0) {
    uVar8 = 0x40 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_00076518;
LAB_000764e4:
    iVar9 = 0x20 - (int)LZCOUNT(uVar4 - 1 & ~uVar4);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00076530;
  }
  else {
    uVar8 = 0x20 - (int)LZCOUNT(uVar8 - 1 & ~uVar8);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_000764e4;
LAB_00076518:
    iVar9 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00076530:
      uVar8 = iVar9 + 0x40;
    }
  }
  uVar2 = (uint)(0x4a - uVar7);
  iVar9 = -((uint)((0x4a - uVar7 & 0xffffffff) >> 3) & 0xc);
  uVar3 = uVar2 & 0x1f;
  uVar4 = *(uint *)((int)local_14 + iVar9 + 4);
  uVar7 = (ulonglong)
          (uVar4 << (0x20 - uVar3 & 0x3f) | *(uint *)((int)local_14 + iVar9 + 8) >> uVar3);
  uVar4 = ((*(int *)((int)local_14 + iVar9) << (0x20 - uVar3 & 0x3f) | uVar4 >> uVar3) ^ 0x200000) +
          (uint)(0xfffffffffffffffe < uVar7);
  uVar3 = uVar4 >> 1;
  uVar4 = (uVar4 * -0x80000000 | (uint)((uVar7 + 1 & 0xffffffff) >> 1)) &
          ~(uint)(uVar8 == (uVar2 & 0x7f));
LAB_000765c0:
  return (f64)CONCAT44((int)(uVar6 << 0x14) + uVar3 + 0x3ff00000,uVar4);
}

