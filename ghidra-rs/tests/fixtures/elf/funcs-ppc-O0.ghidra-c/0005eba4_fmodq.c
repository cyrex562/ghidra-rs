
/* WARNING: Type propagation algorithm not settling */

compiler_rt_f128__struct_0_Abi__struct_1 *
fmodq(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
     compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  compiler_rt_comparef_Order cVar2;
  ulonglong uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  undefined4 in_register_00000020;
  ulonglong uVar5;
  undefined4 in_register_00000028;
  ulonglong uVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_00;
  ulonglong in_r6;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r7;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong in_r8;
  ulonglong uVar10;
  ulonglong in_r9;
  ulonglong uVar11;
  ulonglong in_r10;
  ulonglong uVar12;
  longlong lVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  bool bVar18;
  
  uVar6 = CONCAT44(in_register_00000028,b);
  uVar8 = CONCAT44(in_register_00000020,a);
  pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r8;
                    /* Unresolved local var: f128 amod@[???]
                       Unresolved local var: f128 bmod@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: i32 expB@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
  cVar2 = __cmptf2(in__r7,pcVar4);
  if ((cVar2 == eq) || (cVar2 = __cmptf2(in__r7,pcVar4), cVar2 != eq)) {
LAB_0005edf8:
    pcVar4 = __multf3(__return_storage_ptr__,a,b);
    pcVar4 = __divtf3(pcVar4,(compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar6);
    return pcVar4;
  }
  uVar16 = (ulonglong)((uint)__return_storage_ptr__ >> 0x10) & 0x7fff;
  if (uVar16 == 0x7fff) goto LAB_0005edf8;
  cVar2 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)
                   ((uint)__return_storage_ptr__ & 0x7fffffff),a);
  if (cVar2 < gt) {
    if (cVar2 != eq) {
      return __return_storage_ptr__;
    }
    goto LAB_0005ef28;
  }
  uVar15 = (ulonglong)((uint)in__r7 >> 0x10) & 0x7fff;
  pcVar3 = __return_storage_ptr__;
  if (((uint)__return_storage_ptr__ >> 0x10 & 0x7fff) == 0) {
    pcVar3 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((uint)__return_storage_ptr__ & 0x7fffffff),a,b);
    uVar16 = (ulonglong)((uint)pcVar3 >> 0x10) - 0x78;
  }
  if (((uint)in__r7 >> 0x10 & 0x7fff) == 0) {
    in__r7 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)in__r7 & 0x7fffffff),pcVar4
                      ,(compiler_rt_f128__struct_0_Abi__struct_1 *)in_r9);
    uVar15 = (ulonglong)((uint)in__r7 >> 0x10) - 0x78;
  }
  uVar1 = ZEXT48(pcVar3) & 0xffff | 0x10000;
  uVar5 = ZEXT48(in__r7) & 0xffff | 0x10000;
  if ((int)uVar15 < (int)uVar16) {
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
    lVar7 = uVar16 - uVar15;
    do {
      uVar11 = uVar8 - in_r8;
      lVar13 = uVar1 - (uVar5 + (uVar8 < in_r8));
      uVar9 = in_r6 - in_r10;
      uVar12 = in_r9 & 0xffffffff;
      uVar16 = uVar6 & 0xffffffff;
      uVar14 = 1;
      uVar10 = uVar6 - (in_r9 + (in_r6 < in_r10));
      uVar17 = 1;
      if (uVar16 < uVar12) {
        if ((in_r6 & 0xffffffff) < (in_r10 & 0xffffffff)) goto LAB_0005ed94;
LAB_0005edb4:
        uVar14 = 0;
        if (uVar16 != uVar12) goto LAB_0005edbc;
LAB_0005ed98:
        uVar16 = lVar13 - (ulonglong)(uVar11 < uVar14);
        uVar17 = uVar14;
        if ((longlong)uVar16 < 0) goto LAB_0005ed40;
LAB_0005edcc:
        uVar11 = uVar11 - uVar17;
        if ((uVar11 == 0 && uVar9 == 0) && (uVar16 == 0 && uVar10 == 0)) goto LAB_0005ef28;
        uVar8 = (uVar11 & 0x7fffffff) << 1 | (uVar10 & 0xffffffff) >> 0x1f;
        uVar1 = (uVar16 & 0x7fffffff) << 1 | (uVar11 & 0xffffffff) >> 0x1f;
      }
      else {
        uVar17 = 0;
        if ((in_r10 & 0xffffffff) <= (in_r6 & 0xffffffff)) goto LAB_0005edb4;
LAB_0005ed94:
        if (uVar16 == uVar12) goto LAB_0005ed98;
LAB_0005edbc:
        uVar16 = lVar13 - (ulonglong)(uVar11 < uVar17);
        if (-1 < (longlong)uVar16) goto LAB_0005edcc;
LAB_0005ed40:
        uVar16 = uVar8 & 0xffffffff;
        uVar8 = (uVar8 & 0x7fffffff) << 1 | (uVar6 & 0xffffffff) >> 0x1f;
        uVar1 = (uVar1 & 0x7fffffff) << 1 | uVar16 >> 0x1f;
        uVar10 = uVar6;
        uVar9 = in_r6;
      }
      uVar6 = (uVar10 & 0x7fffffff) << 1 | (uVar9 & 0xffffffff) >> 0x1f;
      in_r6 = (uVar9 & 0x7fffffff) << 1;
      lVar7 = lVar7 + -1;
    } while (lVar7 != 0);
    uVar16 = uVar15;
  }
  uVar12 = 1;
  uVar15 = 1;
  if ((uVar6 & 0xffffffff) < (in_r9 & 0xffffffff)) {
    if ((in_r10 & 0xffffffff) <= (in_r6 & 0xffffffff)) goto LAB_0005ef5c;
  }
  else {
    uVar15 = 0;
    if ((in_r10 & 0xffffffff) <= (in_r6 & 0xffffffff)) {
LAB_0005ef5c:
      uVar12 = 0;
    }
  }
  if ((uVar6 & 0xffffffff) == (in_r9 & 0xffffffff)) {
    uVar15 = uVar12;
  }
  uVar5 = (uVar1 - (uVar5 + (uVar8 < in_r8))) - (ulonglong)(uVar8 - in_r8 < uVar15);
  if (-1 < (longlong)uVar5) {
    uVar8 = (uVar8 - in_r8) - uVar15;
    bVar18 = in_r6 < in_r10;
    in_r6 = in_r6 - in_r10;
    uVar6 = uVar6 - (in_r9 + bVar18);
    uVar1 = uVar5;
    if ((uVar8 == 0 && in_r6 == 0) && (uVar5 == 0 && uVar6 == 0)) {
LAB_0005ef28:
      pcVar4 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      return pcVar4;
    }
  }
  pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar1;
  b_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar6;
  pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8;
  if ((uVar1 & 0xffff0000) == 0) {
    do {
      uVar15 = (uVar6 & 0x7fffffff) << 1 | (in_r6 & 0xffffffff) >> 0x1f;
      b_00 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar15;
      uVar1 = (uVar1 & 0x7fffffff) << 1 | (uVar8 & 0xffffffff) >> 0x1f;
      pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar1;
      uVar8 = (uVar8 & 0x7fffffff) << 1 | (uVar6 & 0xffffffff) >> 0x1f;
      pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)uVar8;
      in_r6 = (in_r6 & 0x7fffffff) << 1;
      uVar16 = uVar16 - 1;
      uVar6 = uVar15;
    } while (uVar1 < 0x10000);
  }
  uVar8 = (ulonglong)((uint)__return_storage_ptr__ >> 0x10) & 0x8000;
  if ((int)uVar16 < 1) {
    pcVar4 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((uint)((uVar16 + 0x78 & 0xffffffff | uVar8) << 0x10) | (uint)pcVar4 & 0xffff)
                      ,pcVar3,b_00);
    uVar8 = (ulonglong)((uint)pcVar4 >> 0x10);
  }
  else {
    uVar8 = uVar8 | uVar16;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         ((uint)((uVar8 & 0xffffffff) << 0x10) | (uint)pcVar4 & 0xffff);
}

