
compiler_rt_f128__struct_0_Abi__struct_1 *
__floattitf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,i128 *a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  undefined4 in_register_00000018;
  uint uVar5;
  undefined4 in_register_00000020;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  uint uVar11;
  ulonglong uVar12;
  longlong lVar13;
  longlong lVar14;
  int local_50 [12];
  uint local_20 [8];
  
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 sign_bit@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && CONCAT44(in_register_00000020,a) == 0) &&
      (in_r5 == 0 && CONCAT44(in_register_00000018,__return_storage_ptr__) == 0)) {
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  uVar6 = (ulonglong)((int)__return_storage_ptr__ >> 0x1f);
  uVar8 = in_r6 ^ uVar6;
  uVar9 = in_r5 ^ uVar6;
  uVar12 = CONCAT44(in_register_00000020,a) ^ uVar6;
  bVar1 = uVar9 - uVar6 < (ulonglong)(uVar8 < uVar6);
  uVar10 = uVar9 - (uVar6 + (uVar8 < uVar6));
  lVar13 = uVar12 - (uVar6 + (uVar9 < uVar6 || bVar1));
  lVar14 = (CONCAT44(in_register_00000018,__return_storage_ptr__) ^ uVar6) -
           (uVar6 + (uVar12 < uVar6 || uVar12 - uVar6 < (ulonglong)(uVar9 < uVar6 || bVar1)));
  if (lVar14 == 0) {
    uVar6 = LZCOUNT((int)lVar13) + 0x20;
    if ((uVar10 & 0xffffffff) == 0) goto LAB_00077aac;
LAB_00077a7c:
    lVar7 = LZCOUNT((int)uVar10);
    if (lVar13 != 0 || lVar14 != 0) goto LAB_00077ac0;
  }
  else {
    uVar6 = LZCOUNT((int)lVar14);
    if ((uVar10 & 0xffffffff) != 0) goto LAB_00077a7c;
LAB_00077aac:
    lVar7 = LZCOUNT((int)uVar8 - ((int)__return_storage_ptr__ >> 0x1f)) + 0x20;
    if (lVar13 != 0 || lVar14 != 0) goto LAB_00077ac0;
  }
  uVar6 = lVar7 + 0x40;
LAB_00077ac0:
  uVar8 = uVar6 ^ 0x7f;
  if (uVar8 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar5 = (uint)(0x70 - uVar8) & 0x1f;
    uVar3 = (uint)((0x70 - uVar8 & 0xffffffff) >> 3) & 0xc;
    uVar5 = (*(int *)((int)local_50 + uVar3) << uVar5 |
            *(uint *)((int)local_50 + uVar3 + 4) >> (0x20 - uVar5 & 0x3f)) ^ 0x10000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    iVar4 = -((uint)((0xe - uVar6 & 0xffffffff) >> 3) & 0xc);
    uVar2 = (uint)(0xe - uVar6) & 0x1f;
    uVar11 = 0x20 - uVar2;
    uVar5 = *(uint *)((int)local_20 + iVar4 + 4);
    uVar3 = *(uint *)((int)local_20 + iVar4 + 8);
    uVar5 = (uint)((((ulonglong)(*(uint *)((int)local_20 + iVar4) >> uVar2) ^ 0x20000) +
                    (ulonglong)
                    CARRY8((ulonglong)
                           (*(uint *)((int)local_20 + iVar4) << (uVar11 & 0x3f) | uVar5 >> uVar2),
                           (ulonglong)
                           CARRY8((ulonglong)(uVar5 << (uVar11 & 0x3f) | uVar3 >> uVar2),
                                  (ulonglong)
                                  (0xfffffffffffffffe <
                                  (ulonglong)
                                  (uVar3 << (uVar11 & 0x3f) |
                                  *(uint *)((int)local_20 + iVar4 + 0xc) >> uVar2)))) & 0xffffffff)
                  >> 1);
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         ((int)uVar8 * 0x10000 + uVar5 + 0x3fff0000 | (uint)__return_storage_ptr__ & 0x80000000);
}

