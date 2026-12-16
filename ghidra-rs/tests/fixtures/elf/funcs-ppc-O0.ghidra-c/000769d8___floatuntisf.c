
f32 __floatuntisf(u128 *a)

{
  undefined4 in_register_00000018;
  longlong lVar1;
  uint uVar2;
  ulonglong in_r4;
  ulonglong in_r5;
  ulonglong in_r6;
  uint uVar3;
  ulonglong uVar4;
  longlong lVar5;
  uint uVar6;
  int iVar7;
  int local_10 [4];
  
  lVar1 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && lVar1 == 0)) {
    return 9.18355e-41;
  }
  uVar2 = (uint)in_r4;
  uVar6 = (uint)in_r5;
  uVar3 = (uint)in_r6;
  if (a == (u128 *)0x0) {
    uVar4 = LZCOUNT(uVar2) + 0x20;
    if ((in_r5 & 0xffffffff) == 0) goto LAB_00076a3c;
LAB_00076a0c:
    lVar5 = LZCOUNT(uVar6);
    if (in_r4 == 0 && lVar1 == 0) goto LAB_00076a4c;
  }
  else {
    uVar4 = LZCOUNT(a);
    if ((in_r5 & 0xffffffff) != 0) goto LAB_00076a0c;
LAB_00076a3c:
    lVar5 = LZCOUNT(uVar3) + 0x20;
    if (in_r4 == 0 && lVar1 == 0) {
LAB_00076a4c:
      uVar4 = lVar5 + 0x40;
    }
  }
  if ((uVar4 ^ 0x7f) < 0x18) {
    uVar2 = uVar3 << (0x17U - (int)(uVar4 ^ 0x7f) & 0x3f) ^ 0x800000;
    goto LAB_00076b50;
  }
                    /* Unresolved local var: bool exact_tie@[???] */
  if ((in_r6 & 0xffffffff) == 0) {
    uVar6 = 0x40 - (int)LZCOUNT(uVar6 - 1 & ~uVar6);
    if ((in_r4 & 0xffffffff) == 0) goto LAB_00076ac4;
LAB_00076a90:
    iVar7 = 0x20 - (int)LZCOUNT(uVar2 - 1 & ~uVar2);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00076adc;
  }
  else {
    uVar6 = 0x20 - (int)LZCOUNT(uVar3 - 1 & ~uVar3);
    if ((in_r4 & 0xffffffff) != 0) goto LAB_00076a90;
LAB_00076ac4:
    iVar7 = 0x40 - (int)LZCOUNT((int)a - 1U & ~(uint)a);
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00076adc:
      uVar6 = iVar7 + 0x40;
    }
  }
  iVar7 = -((uint)((0x67 - uVar4 & 0xffffffff) >> 3) & 0xc);
  uVar3 = (uint)(0x67 - uVar4);
  uVar2 = uVar3 & 0x1f;
  uVar2 = (uint)((((ulonglong)
                   (*(int *)((int)local_10 + iVar7) << (0x20 - uVar2 & 0x3f) |
                   *(uint *)((int)local_10 + iVar7 + 4) >> uVar2) ^ 0x1000000) + 1 & 0xffffffff) >>
                1) & ~(uint)(uVar6 == (uVar3 & 0x7f));
LAB_00076b50:
  return (f32)(uVar2 + ((uint)((-uVar4 - 2 & 0xffffffff) << 0x17) & 0x7f800000));
}

