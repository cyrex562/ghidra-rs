
/* WARNING: Removing unreachable block (ram,0x0007cec4) */

i128 * __fixxfti(i128 *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  i128 *piVar7;
  ulonglong uVar8;
  ulonglong in_r5;
  uint uVar9;
  uint uVar10;
  int local_38 [14];
  
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar8 = in_r5 & 0x7fff;
  if (uVar8 < 0x3fff) {
    piVar7 = (i128 *)0x0;
  }
  else {
    if (0x407d < uVar8) {
      return (i128 *)(-0x80000000 - (uint)((((longlong)(short)in_r5 & 0xffffffffU) >> 0xf & 1) != 1)
                     );
    }
    if (uVar8 < 0x403e) {
      piVar7 = (i128 *)0x0;
      iVar6 = -((uint)((0x3e - uVar8 & 0xffffffff) >> 3) & 0xc);
      uVar5 = (uint)(0x3e - uVar8) & 0x1f;
      uVar10 = 0x20 - uVar5;
      uVar1 = *(uint *)((int)local_38 + iVar6 + 8);
      uVar2 = *(uint *)((int)local_38 + iVar6 + 4);
      uVar3 = uVar1 << (uVar10 & 0x3f) | *(uint *)((int)local_38 + iVar6 + 0xc) >> uVar5;
      uVar4 = uVar2 << (uVar10 & 0x3f) | uVar1 >> uVar5;
      uVar8 = (ulonglong)(*(int *)((int)local_38 + iVar6) << (uVar10 & 0x3f) | uVar2 >> uVar5) &
              0xffff;
    }
    else {
      uVar5 = (uint)(uVar8 + 0x42) & 0x1f;
      uVar9 = 0x20 - uVar5;
      uVar10 = (uint)(uVar8 + 0x42 >> 3) & 0xc;
      uVar3 = *(uint *)((int)local_38 + uVar10 + 0x1c);
      uVar1 = *(uint *)((int)local_38 + uVar10 + 0x18);
      uVar2 = *(uint *)((int)local_38 + uVar10 + 0x14);
      uVar4 = uVar1 << uVar5 | uVar3 >> (uVar9 & 0x3f);
      uVar8 = (ulonglong)(uVar2 << uVar5 | uVar1 >> (uVar9 & 0x3f));
      piVar7 = (i128 *)(*(int *)((int)local_38 + uVar10 + 0x10) << uVar5 | uVar2 >> (uVar9 & 0x3f));
      uVar3 = uVar3 << uVar5;
    }
    if ((short)in_r5 < 0) {
      return (i128 *)-((uint)(uVar8 != 0 ||
                             -uVar8 < (ulonglong)
                                      ((ulonglong)uVar4 != 0 ||
                                      -(ulonglong)uVar4 < (ulonglong)(uVar3 != 0))) + (int)piVar7);
    }
  }
  return piVar7;
}

