
compiler_rt_f80__struct_2_Abi *
__floattixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,i128 *a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong lVar6;
  u16 uVar7;
  ulonglong in_r5;
  int iVar8;
  uint uVar9;
  ulonglong in_r6;
  uint uVar10;
  ulonglong in_r7;
  ushort uVar11;
  ulonglong in_r8;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  uint uVar15;
  ulonglong uVar16;
  longlong lVar17;
  uint uVar18;
  int local_4c [11];
  int local_20 [8];
  
                    /* Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r8 == 0 && in_r6 == 0) && (in_r7 == 0 && in_r5 == 0)) {
    uVar7 = 0;
    uVar10 = 0;
    uVar9 = 0;
    goto LAB_00079cd4;
  }
  uVar9 = (uint)in_r5;
  uVar5 = (ulonglong)((int)uVar9 >> 0x1f);
  uVar12 = in_r8 ^ uVar5;
  uVar13 = in_r7 ^ uVar5;
  uVar16 = in_r6 ^ uVar5;
  bVar1 = uVar13 - uVar5 < (ulonglong)(uVar12 < uVar5);
  uVar14 = uVar13 - (uVar5 + (uVar12 < uVar5));
  lVar17 = uVar16 - (uVar5 + (uVar13 < uVar5 || bVar1));
  lVar4 = (in_r5 ^ uVar5) -
          (uVar5 + (uVar16 < uVar5 || uVar16 - uVar5 < (ulonglong)(uVar13 < uVar5 || bVar1)));
  if (lVar4 == 0) {
    uVar5 = LZCOUNT((int)lVar17) + 0x20;
    if ((uVar14 & 0xffffffff) == 0) goto LAB_00079b1c;
LAB_00079af0:
    lVar6 = LZCOUNT((int)uVar14);
    if (lVar17 == 0 && lVar4 == 0) goto LAB_00079b2c;
  }
  else {
    uVar5 = LZCOUNT((int)lVar4);
    if ((uVar14 & 0xffffffff) != 0) goto LAB_00079af0;
LAB_00079b1c:
    lVar6 = LZCOUNT((int)uVar12 - ((int)uVar9 >> 0x1f)) + 0x20;
    if (lVar17 == 0 && lVar4 == 0) {
LAB_00079b2c:
      uVar5 = lVar6 + 0x40;
    }
  }
  if ((uVar5 ^ 0x7f) < 0x40) {
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar3 = (uint)((uVar5 ^ 0x40) >> 3) & 0xc;
    uVar18 = (uint)(uVar5 ^ 0x40) & 0x1f;
    uVar9 = *(uint *)((int)local_4c + uVar3 + 8);
    uVar10 = *(uint *)((int)local_4c + uVar3 + 4);
    uVar11 = (ushort)(*(int *)((int)local_4c + uVar3) << uVar18) |
             (ushort)(uVar10 >> (0x20 - uVar18 & 0x3f));
    uVar10 = uVar10 << uVar18 | uVar9 >> (0x20 - uVar18 & 0x3f);
    uVar9 = uVar9 << uVar18;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    if ((in_r8 & 0xffffffff) == 0) {
      uVar18 = 0x40 - (int)LZCOUNT((uint)in_r7 - 1 & ~(uint)in_r7);
      if ((in_r6 & 0xffffffff) == 0) goto LAB_00079c00;
LAB_00079bcc:
      iVar8 = 0x20 - (int)LZCOUNT((uint)in_r6 - 1 & ~(uint)in_r6);
      if (in_r8 == 0 && in_r7 == 0) goto LAB_00079c18;
    }
    else {
      uVar18 = 0x20 - (int)LZCOUNT((uint)in_r8 - 1 & ~(uint)in_r8);
      if ((in_r6 & 0xffffffff) != 0) goto LAB_00079bcc;
LAB_00079c00:
      iVar8 = 0x40 - (int)LZCOUNT(uVar9 - 1 & ~uVar9);
      if (in_r8 == 0 && in_r7 == 0) {
LAB_00079c18:
        uVar18 = iVar8 + 0x40;
      }
    }
    uVar3 = (uint)(uVar5 ^ 0x3f);
    iVar8 = -((uint)((uVar5 ^ 0x3f) >> 3) & 0xc);
    uVar2 = uVar3 & 0x1f;
    uVar15 = 0x20 - uVar2;
    uVar9 = *(uint *)((int)local_20 + iVar8 + 4);
    uVar10 = *(uint *)((int)local_20 + iVar8 + 8);
    uVar13 = (ulonglong)
             (uVar10 << (uVar15 & 0x3f) | *(uint *)((int)local_20 + iVar8 + 0xc) >> uVar2);
    uVar14 = (ulonglong)(uVar9 << (uVar15 & 0x3f) | uVar10 >> uVar2);
    uVar12 = (ulonglong)(0xfffffffffffffffe < uVar13);
    uVar16 = uVar14 + uVar12;
    uVar12 = (ulonglong)(*(int *)((int)local_20 + iVar8) << (uVar15 & 0x3f) | uVar9 >> uVar2) +
             (ulonglong)CARRY8(uVar14,uVar12);
    uVar10 = (uint)((uVar12 & 0xffffffff) << 0x1f) | (uint)((uVar16 & 0xffffffff) >> 1);
    uVar11 = (ushort)((uVar12 & 0xffffffff) >> 1) & 0x7fff;
    uVar9 = ((uint)((uVar16 & 0xffffffff) << 0x1f) | (uint)((uVar13 + 1 & 0xffffffff) >> 1)) &
            ~(uint)(uVar18 == (uVar3 & 0x7f));
  }
  uVar7 = (short)(uVar5 ^ 0x7f) + uVar11 + 0x3fff | (ushort)(in_r5 >> 0x10) & 0x8000;
  uVar10 = uVar10 | 0x80000000;
LAB_00079cd4:
  *(uint *)&__return_storage_ptr__->mantissa = uVar10;
  __return_storage_ptr__->exponent = uVar7;
  *(uint *)((int)&__return_storage_ptr__->mantissa + 4) = uVar9;
  return __return_storage_ptr__;
}

