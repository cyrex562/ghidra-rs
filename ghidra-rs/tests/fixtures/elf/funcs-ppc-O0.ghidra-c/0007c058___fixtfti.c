
/* WARNING: Removing unreachable block (ram,0x0007c1f0) */

i128 * __fixtfti(i128 *__return_storage_ptr__,compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  i128 *piVar6;
  ulonglong uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint local_38 [14];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar9 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  if (uVar9 < 0x3fff) {
    piVar6 = (i128 *)0x0;
  }
  else {
    if (uVar9 - 0x407e < 0xffffff81) {
      return (i128 *)(-0x80000000 -
                     (uint)((~ZEXT48(__return_storage_ptr__) & 0xffffffff) >> 0x1f != 0));
    }
    if (uVar9 < 0x406f) {
      uVar7 = 0x6f - (ulonglong)((uint)__return_storage_ptr__ >> 0x10);
      iVar5 = -((uint)((uVar7 & 0xffffffff) >> 3) & 0xc);
      uVar4 = (uint)uVar7 & 0x1f;
      uVar1 = *(uint *)((int)local_38 + iVar5 + 8);
      uVar10 = 0x20 - uVar4;
      uVar2 = *(uint *)((int)local_38 + iVar5 + 4);
      uVar9 = uVar1 << (uVar10 & 0x3f) | *(uint *)((int)local_38 + iVar5 + 0xc) >> uVar4;
      uVar3 = uVar2 << (uVar10 & 0x3f) | uVar1 >> uVar4;
      uVar1 = *(uint *)((int)local_38 + iVar5) << (uVar10 & 0x3f) | uVar2 >> uVar4;
      piVar6 = (i128 *)(*(uint *)((int)local_38 + iVar5) >> uVar4);
    }
    else {
      uVar7 = (ulonglong)((uint)__return_storage_ptr__ >> 0x10) + 0x11;
      uVar4 = (uint)uVar7 & 0x1f;
      uVar8 = 0x20 - uVar4;
      uVar10 = (uint)(uVar7 >> 3) & 0xc;
      uVar9 = *(uint *)((int)local_38 + uVar10 + 0x1c);
      uVar1 = *(uint *)((int)local_38 + uVar10 + 0x18);
      uVar2 = *(uint *)((int)local_38 + uVar10 + 0x14);
      uVar3 = uVar1 << uVar4 | uVar9 >> (uVar8 & 0x3f);
      uVar1 = uVar2 << uVar4 | uVar1 >> (uVar8 & 0x3f);
      piVar6 = (i128 *)(*(int *)((int)local_38 + uVar10 + 0x10) << uVar4 | uVar2 >> (uVar8 & 0x3f));
      uVar9 = uVar9 << uVar4;
    }
    if ((int)__return_storage_ptr__ < 0) {
      return (i128 *)-((uint)((ulonglong)uVar1 != 0 ||
                             -(ulonglong)uVar1 <
                             (ulonglong)
                             ((ulonglong)uVar3 != 0 || -(ulonglong)uVar3 < (ulonglong)(uVar9 != 0)))
                      + (int)piVar6);
    }
  }
  return piVar6;
}

