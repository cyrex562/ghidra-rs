
/* WARNING: Removing unreachable block (ram,0x0007e4dc) */

i128 * __fixhfti(i128 *__return_storage_ptr__,u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  i128 *piVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  int local_28 [10];
  
                    /* Unresolved local var: u16 a_rep@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u16 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar7 = (ulonglong)((uint)__return_storage_ptr__ >> 10) & 0x1f;
  if (uVar7 < 0xf) {
    piVar6 = (i128 *)0x0;
  }
  else {
    if (uVar7 == 0x1f) {
      return (i128 *)(-0x80000000 - (uint)((uint)__return_storage_ptr__ >> 0xf != 1));
    }
    if (uVar7 < 0x19) {
      piVar6 = (i128 *)0x0;
      uVar7 = 0;
      uVar3 = ((uint)__return_storage_ptr__ & 0x3ff | 0x400) >>
              (9 - ((uint)__return_storage_ptr__ >> 10) & 0xf);
      uVar8 = 0;
    }
    else {
      uVar4 = (uint)(uVar7 + 0x67) & 0x1f;
      uVar9 = 0x20 - uVar4;
      uVar5 = (uint)(uVar7 + 0x67 >> 3) & 0xc;
      uVar3 = *(uint *)((int)local_28 + uVar5 + 0xc);
      uVar1 = *(uint *)((int)local_28 + uVar5 + 8);
      uVar2 = *(uint *)((int)local_28 + uVar5 + 4);
      uVar8 = (ulonglong)(uVar1 << uVar4 | uVar3 >> (uVar9 & 0x3f));
      uVar7 = (ulonglong)(uVar2 << uVar4 | uVar1 >> (uVar9 & 0x3f));
      piVar6 = (i128 *)(*(int *)((int)local_28 + uVar5) << uVar4 | uVar2 >> (uVar9 & 0x3f));
      uVar3 = uVar3 << uVar4;
    }
    if ((short)__return_storage_ptr__ < 0) {
      return (i128 *)-((uint)(uVar7 != 0 ||
                             -uVar7 < (ulonglong)(uVar8 != 0 || -uVar8 < (ulonglong)(uVar3 != 0))) +
                      (int)piVar6);
    }
  }
  return piVar6;
}

