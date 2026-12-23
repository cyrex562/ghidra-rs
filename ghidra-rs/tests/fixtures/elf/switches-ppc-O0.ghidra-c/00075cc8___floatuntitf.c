
compiler_rt_f128__struct_0_Abi__struct_1 *
__floatuntitf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u128 *a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  undefined4 in_register_00000018;
  longlong lVar4;
  uint uVar5;
  undefined4 in_register_00000020;
  longlong lVar6;
  ulonglong in_r5;
  longlong in_r6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  int local_48 [12];
  uint local_18 [6];
  
  lVar6 = CONCAT44(in_register_00000020,a);
  lVar4 = CONCAT44(in_register_00000018,__return_storage_ptr__);
                    /* Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u128 result@[???]
                       Unresolved local var: u8 exp@[???] */
  if ((in_r6 == 0 && lVar6 == 0) && (in_r5 == 0 && lVar4 == 0)) {
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  if (__return_storage_ptr__ == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
    uVar9 = LZCOUNT(a) + 0x20;
    if ((in_r5 & 0xffffffff) != 0) goto LAB_00075cfc;
LAB_00075d34:
    lVar7 = LZCOUNT((int)in_r6) + 0x20;
    if (lVar6 != 0 || lVar4 != 0) goto LAB_00075d48;
  }
  else {
    uVar9 = LZCOUNT(__return_storage_ptr__);
    if ((in_r5 & 0xffffffff) == 0) goto LAB_00075d34;
LAB_00075cfc:
    lVar7 = LZCOUNT((int)in_r5);
    if (lVar6 != 0 || lVar4 != 0) goto LAB_00075d48;
  }
  uVar9 = lVar7 + 0x40;
LAB_00075d48:
  uVar8 = uVar9 ^ 0x7f;
  if (uVar8 < 0x71) {
                    /* Unresolved local var: u7 shift_amt@[???] */
    uVar5 = (uint)(0x70 - uVar8) & 0x1f;
    uVar2 = (uint)((0x70 - uVar8 & 0xffffffff) >> 3) & 0xc;
    uVar5 = (*(int *)((int)local_48 + uVar2) << uVar5 |
            *(uint *)((int)local_48 + uVar2 + 4) >> (0x20 - uVar5 & 0x3f)) ^ 0x10000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    iVar3 = -((uint)((0xe - uVar9 & 0xffffffff) >> 3) & 0xc);
    uVar5 = *(uint *)((int)local_18 + iVar3 + 4);
    uVar1 = (uint)(0xe - uVar9) & 0x1f;
    uVar2 = *(uint *)((int)local_18 + iVar3 + 8);
    uVar10 = 0x20 - uVar1;
    uVar5 = (uint)((((ulonglong)(*(uint *)((int)local_18 + iVar3) >> uVar1) ^ 0x20000) +
                    (ulonglong)
                    CARRY8((ulonglong)
                           (*(uint *)((int)local_18 + iVar3) << (uVar10 & 0x3f) | uVar5 >> uVar1),
                           (ulonglong)
                           CARRY8((ulonglong)(uVar5 << (uVar10 & 0x3f) | uVar2 >> uVar1),
                                  (ulonglong)
                                  (0xfffffffffffffffe <
                                  (ulonglong)
                                  (uVar2 << (uVar10 & 0x3f) |
                                  *(uint *)((int)local_18 + iVar3 + 0xc) >> uVar1)))) & 0xffffffff)
                  >> 1);
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)((int)(uVar8 << 0x10) + uVar5 + 0x3fff0000);
}

