
compiler_rt_f128__struct_0_Abi__struct_1
fmodq(compiler_rt_f128__struct_0_Abi__struct_1 *param_1,
     compiler_rt_f128__struct_0_Abi__struct_1 *param_2)

{
  uint uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  ulonglong uVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  compiler_rt_comparef_Order cVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x2;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x3;
  ulonglong uVar6;
  longlong lVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong uVar10;
  uint uVar11;
  ulonglong uVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar13;
  
  cVar13.hi = (ulong64)param_2;
  cVar13.lo = (ulong64)param_1;
  cVar5 = __cmptf2(in_x2,in_x3);
  if ((cVar5 == eq) || (cVar5 = __cmptf2(in_x2,in_x3), cVar5 != eq)) {
LAB_1400125cc:
    cVar13 = __multf3(param_1,param_2);
    __multf3(param_1,param_2);
    cVar13 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
    return cVar13;
  }
  uVar12 = (ulonglong)param_2 >> 0x30 & 0x7fff;
  if ((int)uVar12 == 0x7fff) goto LAB_1400125cc;
  uVar8 = (ulonglong)param_2 & 0x7fffffffffffffff;
  cVar5 = __cmptf2(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                           ((ulonglong)param_2 & 0x7fffffffffffffff));
  if ((int)cVar5 < 1) {
    if (cVar5 != eq) {
      return cVar13;
    }
    goto LAB_14001272c;
  }
  uVar10 = (ulonglong)in_x3 >> 0x30 & 0x7fff;
  iVar9 = (int)uVar10;
  if ((int)uVar12 == 0) {
    cVar13 = __multf3(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                              ((ulonglong)param_2 & 0x7fffffffffffffff));
    uVar8 = cVar13.hi;
    param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
    uVar12 = (uVar8 >> 0x30) + 0xffffff88;
    if (iVar9 == 0) goto LAB_140012674;
LAB_14001256c:
    uVar8 = uVar8 & 0xffffffffffff | 0x1000000000000;
    uVar6 = (ulonglong)in_x3 & 0xffffffffffff | 0x1000000000000;
    if ((int)uVar12 <= iVar9) goto LAB_140012584;
LAB_1400126c8:
    do {
      while( true ) {
        uVar3 = (longlong)param_1 - (longlong)in_x2;
        lVar7 = uVar8 - (uVar6 + (param_1 < in_x2));
        if (lVar7 < 0) break;
        if (lVar7 == 0 && uVar3 == 0) goto LAB_14001272c;
        uVar8 = uVar3 >> 0x3f | lVar7 * 2;
        uVar11 = (int)uVar12 - 1;
        uVar12 = (ulonglong)uVar11;
        param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar3 * 2);
        if ((int)uVar11 <= (int)uVar10) goto LAB_1400126f0;
      }
      uVar8 = (ulonglong)param_1 >> 0x3f | uVar8 << 1;
      uVar11 = (int)uVar12 - 1;
      uVar12 = (ulonglong)uVar11;
      param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((longlong)param_1 << 1);
    } while ((int)uVar10 < (int)uVar11);
LAB_1400126f0:
    uVar12 = uVar10 & 0xffffffff;
    pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((longlong)param_1 - (longlong)in_x2);
    uVar10 = uVar8 - (uVar6 + (param_1 < in_x2));
  }
  else {
    if (iVar9 != 0) goto LAB_14001256c;
LAB_140012674:
    cVar13 = __multf3(in_x2,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                            ((ulonglong)in_x3 & 0x7fffffffffffffff));
    in_x2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
    uVar10 = (cVar13.hi >> 0x30) + 0xffffff88;
    uVar8 = uVar8 & 0xffffffffffff | 0x1000000000000;
    uVar6 = cVar13.hi & 0xffffffffffff | 0x1000000000000;
    if ((int)uVar10 < (int)uVar12) goto LAB_1400126c8;
LAB_140012584:
    pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((longlong)param_1 - (longlong)in_x2);
    uVar10 = uVar8 - (uVar6 + (param_1 < in_x2));
  }
  uVar11 = (uint)uVar12;
  if ((longlong)uVar10 < 0) {
    uVar6 = uVar8 >> 0x30;
  }
  else {
    if (uVar10 == 0 && pcVar2 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
LAB_14001272c:
      cVar13 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
      return cVar13;
    }
    uVar6 = uVar10 >> 0x30;
    param_1 = pcVar2;
    uVar8 = uVar10;
  }
  while (uVar6 == 0) {
    uVar10 = (ulonglong)param_1 >> 0x3f;
    param_1 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((longlong)param_1 << 1);
    uVar11 = (int)uVar12 - 1;
    uVar12 = (ulonglong)uVar11;
    uVar6 = (uVar8 & 0x7fffffffffffffff) >> 0x2f;
    uVar8 = uVar10 | uVar8 << 1;
  }
  uVar1 = (ushort)((ulonglong)param_2 >> 0x30) & 0x8000;
  if ((int)uVar11 < 1) {
    cVar13 = __multf3(param_1,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                              (uVar8 & 0xffffffffffff | (ulonglong)(uVar11 + 0x78 | uVar1) << 0x30))
    ;
    return cVar13;
  }
  cVar4.hi = uVar8 & 0xffffffffffff | (ulonglong)(uVar1 | uVar11) << 0x30;
  cVar4.lo = (ulong64)param_1;
  return cVar4;
}

