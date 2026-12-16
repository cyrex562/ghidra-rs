
compiler_rt_f80__struct_2_Abi *
__floatuntixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u128 *a)

{
  uint uVar1;
  longlong lVar2;
  u16 uVar3;
  ulonglong in_r5;
  ulonglong uVar4;
  uint uVar5;
  ulonglong in_r6;
  ulonglong uVar6;
  uint uVar7;
  ulonglong in_r7;
  ulonglong uVar8;
  ushort uVar9;
  ulonglong in_r8;
  uint uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  int local_44 [11];
  int local_18 [6];
  
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r8 == 0 && in_r6 == 0) && (in_r7 == 0 && in_r5 == 0)) {
    uVar3 = 0;
    uVar7 = 0;
    uVar5 = 0;
    goto LAB_000778e0;
  }
  uVar7 = (uint)in_r6;
  uVar13 = (uint)in_r7;
  uVar5 = (uint)in_r5;
  uVar10 = (uint)in_r8;
  if ((in_r5 & 0xffffffff) == 0) {
    uVar11 = LZCOUNT(uVar7) + 0x20;
    if ((in_r7 & 0xffffffff) == 0) goto LAB_00077730;
LAB_00077704:
    lVar2 = LZCOUNT(uVar13);
    if (in_r6 == 0 && in_r5 == 0) goto LAB_00077740;
  }
  else {
    uVar11 = LZCOUNT(uVar5);
    if ((in_r7 & 0xffffffff) != 0) goto LAB_00077704;
LAB_00077730:
    lVar2 = LZCOUNT(uVar10) + 0x20;
    if (in_r6 == 0 && in_r5 == 0) {
LAB_00077740:
      uVar11 = lVar2 + 0x40;
    }
  }
  if ((uVar11 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar13 = (uint)(uVar11 ^ 0x40) & 0x1f;
    uVar10 = (uint)((uVar11 ^ 0x40) >> 3) & 0xc;
    uVar5 = *(uint *)((int)local_44 + uVar10 + 8);
    uVar7 = *(uint *)((int)local_44 + uVar10 + 4);
    uVar9 = (ushort)(*(int *)((int)local_44 + uVar10) << uVar13) |
            (ushort)(uVar7 >> (0x20 - uVar13 & 0x3f));
    uVar7 = uVar7 << uVar13 | uVar5 >> (0x20 - uVar13 & 0x3f);
    uVar5 = uVar5 << uVar13;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    if ((in_r8 & 0xffffffff) == 0) {
      uVar13 = 0x40 - (int)LZCOUNT(uVar13 - 1 & ~uVar13);
      if ((in_r6 & 0xffffffff) == 0) goto LAB_00077810;
LAB_000777dc:
      iVar15 = 0x20 - (int)LZCOUNT(uVar7 - 1 & ~uVar7);
      if (in_r8 == 0 && in_r7 == 0) goto LAB_00077828;
    }
    else {
      uVar13 = 0x20 - (int)LZCOUNT(uVar10 - 1 & ~uVar10);
      if ((in_r6 & 0xffffffff) != 0) goto LAB_000777dc;
LAB_00077810:
      iVar15 = 0x40 - (int)LZCOUNT(uVar5 - 1 & ~uVar5);
      if (in_r8 == 0 && in_r7 == 0) {
LAB_00077828:
        uVar13 = iVar15 + 0x40;
      }
    }
    iVar15 = -((uint)((uVar11 ^ 0x3f) >> 3) & 0xc);
    uVar5 = *(uint *)((int)local_18 + iVar15 + 4);
    uVar10 = (uint)(uVar11 ^ 0x3f);
    uVar1 = uVar10 & 0x1f;
    uVar7 = *(uint *)((int)local_18 + iVar15 + 8);
    uVar14 = 0x20 - uVar1;
    uVar4 = (ulonglong)(uVar7 << (uVar14 & 0x3f) | *(uint *)((int)local_18 + iVar15 + 0xc) >> uVar1)
    ;
    uVar6 = (ulonglong)(uVar5 << (uVar14 & 0x3f) | uVar7 >> uVar1);
    uVar12 = (ulonglong)(0xfffffffffffffffe < uVar4);
    uVar8 = uVar6 + uVar12;
    uVar12 = (ulonglong)(*(int *)((int)local_18 + iVar15) << (uVar14 & 0x3f) | uVar5 >> uVar1) +
             (ulonglong)CARRY8(uVar6,uVar12);
    uVar7 = (uint)((uVar12 & 0xffffffff) << 0x1f) | (uint)((uVar8 & 0xffffffff) >> 1);
    uVar9 = (ushort)((uVar12 & 0xffffffff) >> 1) & 0x7fff;
    uVar5 = ((uint)((uVar8 & 0xffffffff) << 0x1f) | (uint)((uVar4 + 1 & 0xffffffff) >> 1)) &
            ~(uint)(uVar13 == (uVar10 & 0x7f));
  }
  uVar3 = (short)(uVar11 ^ 0x7f) + uVar9 + 0x3fff;
  uVar7 = uVar7 | 0x80000000;
LAB_000778e0:
  *(uint *)&__return_storage_ptr__->mantissa = uVar7;
  __return_storage_ptr__->exponent = uVar3;
  *(uint *)((int)&__return_storage_ptr__->mantissa + 4) = uVar5;
  return __return_storage_ptr__;
}

