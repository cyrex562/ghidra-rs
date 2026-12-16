
/* WARNING: Removing unreachable block (ram,0x0007e8b4) */
/* WARNING: Unknown calling convention */

i128 * __fixdfti(f64 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  i128 *piVar5;
  uint uVar7;
  ulonglong uVar6;
  uint uVar8;
  uint uVar9;
  int local_30 [8];
  uint local_10;
  uint uStack_c;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sig_mask@[???]
                       Unresolved local var: u64 a_rep@[???]
                       Unresolved local var: u64 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i128 result@[???] */
  local_10 = (uint)((ulonglong)a >> 0x20);
  uVar8 = local_10 >> 0x14 & 0x7ff;
  if (uVar8 < 0x3ff) {
    piVar5 = (i128 *)0x0;
  }
  else {
    if (uVar8 - 0x47e < 0xffffff81) {
      return (i128 *)(-0x80000000 - (uint)(-1 < (longlong)a));
    }
    uStack_c = SUB84(a,0);
    uVar7 = local_10 & 0xfffff | 0x100000;
    if (uVar8 < 0x433) {
      uVar8 = 0x33 - (local_10 >> 0x14) & 0x3f;
      uVar2 = uVar7 >> uVar8;
      piVar5 = (i128 *)0x0;
      uVar8 = uStack_c >> uVar8 | uVar7 << (0x20 - uVar8 & 0x3f) | uVar7 >> (uVar8 - 0x20 & 0x3f);
      uVar6 = 0;
    }
    else {
      uVar6 = (ulonglong)(local_10 >> 0x14) + 0x4d;
      uVar3 = (uint)uVar6 & 0x1f;
      uVar9 = 0x20 - uVar3;
      uVar4 = (uint)(uVar6 >> 3) & 0xc;
      uVar8 = *(uint *)((int)local_30 + uVar4 + 0xc);
      uVar7 = *(uint *)((int)local_30 + uVar4 + 8);
      uVar1 = *(uint *)((int)local_30 + uVar4 + 4);
      uVar2 = uVar7 << uVar3 | uVar8 >> (uVar9 & 0x3f);
      uVar6 = (ulonglong)(uVar1 << uVar3 | uVar7 >> (uVar9 & 0x3f));
      piVar5 = (i128 *)(*(int *)((int)local_30 + uVar4) << uVar3 | uVar1 >> (uVar9 & 0x3f));
      uVar8 = uVar8 << uVar3;
    }
    if ((longlong)a < 0) {
      return (i128 *)-((uint)(uVar6 != 0 ||
                             -uVar6 < (ulonglong)
                                      ((ulonglong)uVar2 != 0 ||
                                      -(ulonglong)uVar2 < (ulonglong)(uVar8 != 0))) + (int)piVar5);
    }
  }
  return piVar5;
}

