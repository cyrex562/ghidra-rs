
/* WARNING: Removing unreachable block (ram,0x0007db94) */
/* WARNING: Unknown calling convention */

i128 * __fixsfti(f32 a)

{
  uint uVar1;
  uint uVar2;
  float fVar3;
  uint uVar4;
  uint uVar5;
  i128 *piVar6;
  uint uVar8;
  ulonglong uVar7;
  ulonglong uVar9;
  uint uVar10;
  undefined4 in_f1;
  int local_28 [10];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i128 result@[???] */
  fVar3 = (float)(double)CONCAT44(a,in_f1);
  uVar8 = (uint)fVar3 >> 0x17 & 0xff;
  if (uVar8 < 0x7f) {
    piVar6 = (i128 *)0x0;
  }
  else {
    if (uVar8 - 0xfe < 0xffffff81) {
      return (i128 *)(-0x80000000 - (uint)(-1 < (int)fVar3));
    }
    if (uVar8 < 0x96) {
      piVar6 = (i128 *)0x0;
      uVar7 = 0;
      uVar8 = ((uint)fVar3 & 0x7fffff | 0x800000) >> (0x16 - ((uint)fVar3 >> 0x17) & 0x1f);
      uVar9 = 0;
    }
    else {
      uVar7 = (ulonglong)((uint)fVar3 >> 0x17) + 0x6a;
      uVar4 = (uint)uVar7 & 0x1f;
      uVar10 = 0x20 - uVar4;
      uVar5 = (uint)(uVar7 >> 3) & 0xc;
      uVar8 = *(uint *)((int)local_28 + uVar5 + 0xc);
      uVar1 = *(uint *)((int)local_28 + uVar5 + 8);
      uVar2 = *(uint *)((int)local_28 + uVar5 + 4);
      uVar9 = (ulonglong)(uVar1 << uVar4 | uVar8 >> (uVar10 & 0x3f));
      uVar7 = (ulonglong)(uVar2 << uVar4 | uVar1 >> (uVar10 & 0x3f));
      piVar6 = (i128 *)(*(int *)((int)local_28 + uVar5) << uVar4 | uVar2 >> (uVar10 & 0x3f));
      uVar8 = uVar8 << uVar4;
    }
    if ((int)fVar3 < 0) {
      return (i128 *)-((uint)(uVar7 != 0 ||
                             -uVar7 < (ulonglong)(uVar9 != 0 || -uVar9 < (ulonglong)(uVar8 != 0))) +
                      (int)piVar6);
    }
  }
  return piVar6;
}

