
int rem_pio2l__func_39(longdouble *param_1,longdouble (*param_2) [2])

{
  int iVar1;
  int iVar2;
  double *pdVar3;
  compiler_rt_comparef_Order cVar4;
  int iVar5;
  uint uVar6;
  long64 lVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  int in_w5;
  ulong64 in_x6;
  longlong lVar11;
  uint uVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar15;
  undefined8 uVar16;
  double dVar17;
  double dVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar19;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar20;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar21;
  __const_f64 _Var22;
  __f64 _Var23;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_d0;
  ulonglong uStack_c8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c0;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_b8;
  double local_b0 [4];
  double local_90;
  double local_88;
  double local_80;
  double dStack_78;
  
  pcVar13 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_1 + 8);
  uVar12 = (ushort)((ulonglong)pcVar13 >> 0x30) & 0x7fff;
  if (0x402c921effffffff < ((ulonglong)pcVar13 & 0x7fffffff00000000)) {
    local_d0 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1;
    if (uVar12 == 0x7fff) {
      cVar19 = __subtf3(local_d0,pcVar13);
      (*param_2)[0] = (longdouble)cVar19;
      uVar16 = *(undefined8 *)*param_2;
      *(undefined8 *)((longlong)*param_2 + 0x18) = *(undefined8 *)((longlong)*param_2 + 8);
      *(undefined8 *)(*param_2 + 1) = uVar16;
      return 0;
    }
    uStack_c8 = (ulonglong)pcVar13 & 0x7fffffffffffffff;
    iVar5 = -0x80000000;
    if (0x8000ffffffffffff < ~uStack_c8 ||
        CARRY8(~uStack_c8 + 0x7fff000000000000,
               (ulonglong)(local_d0 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0))) {
      iVar5 = 0x7fffffff;
    }
    iVar2 = (int)LZCOUNT(uStack_c8);
    if (uStack_c8 == 0) {
      iVar2 = (int)LZCOUNT(local_d0) + 0x40;
    }
    iVar1 = -0x80000000;
    if (local_d0 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uStack_c8 != 0) {
      iVar1 = -0x3fef - iVar2;
    }
    iVar2 = uVar12 - 0x3fff;
    if (((ulonglong)pcVar13 & 0x7fff000000000000) == 0) {
      iVar2 = iVar1;
    }
    if (uVar12 != 0x7fff) {
      iVar5 = iVar2;
    }
    ldexp__func_45((longdouble *)&local_c0,(longdouble *)&local_d0,0x17 - iVar5);
    iVar5 = __fixtfsi(local_c0);
    local_b0[0] = (double)iVar5;
    __extenddftf2(local_b0[0]);
    cVar19 = __subtf3(local_c0,pcStack_b8);
    cVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    iVar5 = __fixtfsi((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo);
    local_b0[1] = (double)iVar5;
    __extenddftf2(local_b0[1]);
    cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    cVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    iVar5 = __fixtfsi((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo);
    local_b0[2] = (double)iVar5;
    __extenddftf2(local_b0[2]);
    cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    cVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    iVar5 = __fixtfsi((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo);
    local_b0[3] = (double)iVar5;
    __extenddftf2(local_b0[3]);
    cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    cVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    local_90 = __trunctfdf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo);
    lVar11 = 4;
    do {
      pdVar3 = local_b0 + lVar11;
      lVar11 = lVar11 + -1;
    } while (*pdVar3 == 0.0);
    _Var23.ptr = (ulonglong)(uVar12 - 0x4016);
    _Var22.len = (ulong64)&local_88;
    _Var22.ptr = local_b0;
    _Var23.len._0_4_ = (int)lVar11 + 2;
    _Var23.len._4_4_ = 0;
    uVar6 = rem_pio2_large(_Var22,_Var23,3,in_w5,in_x6);
    dVar17 = local_88 + local_80 + dStack_78;
    dVar18 = (local_80 + dStack_78) - (dVar17 - local_88);
    cVar19 = __extenddftf2(dVar17);
    if ((longlong)pcVar13 < 0) {
      *(ulong64 *)*param_2 = cVar19.lo;
      *(ulong64 *)((longlong)*param_2 + 8) = cVar19.hi ^ 0x8000000000000000;
      cVar19 = __extenddftf2(dVar18);
      *(ulong64 *)(*param_2 + 1) = cVar19.lo;
      *(ulong64 *)((longlong)*param_2 + 0x18) = cVar19.hi ^ 0x8000000000000000;
      return -uVar6;
    }
    (*param_2)[0] = (longdouble)cVar19;
    cVar19 = __extenddftf2(dVar18);
    goto LAB_140009534;
  }
  cVar19 = __multf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1,pcVar13);
  cVar19 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
  cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
  pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi;
  pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo;
  lVar7 = __fixtfdi(pcVar13);
  uVar6 = (uint)lVar7 & 0x7fffffff;
  __multf3(pcVar13,pcVar9);
  cVar20 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1,
                    *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_1 + 8));
  __multf3(pcVar13,pcVar9);
  cVar21 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi);
  cVar4 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.hi);
  if ((int)cVar4 < 0) {
    uVar6 = uVar6 - 1;
    cVar19 = __subtf3(pcVar13,pcVar9);
LAB_1400095b4:
    __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    cVar20 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_1,
                      *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_1 + 8));
    __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
  }
  else {
    cVar21 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi);
    cVar4 = __getf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.hi);
    if (0 < (int)cVar4) {
      uVar6 = uVar6 + 1;
      cVar19 = __addtf3(pcVar13,pcVar9);
      goto LAB_1400095b4;
    }
  }
  pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi;
  pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo;
  pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi;
  pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo;
  cVar19 = __subtf3(pcVar14,pcVar15);
  (*param_2)[0] = (longdouble)cVar19;
  if (0x33 < (int)(uVar12 - (cVar19.hi._6_2_ & 0x7fff))) {
    __multf3(pcVar13,pcVar9);
    cVar20 = __subtf3(pcVar14,pcVar15);
    pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi;
    pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo;
    cVar19 = __multf3(pcVar13,pcVar9);
    cVar21 = __subtf3(pcVar14,pcVar15);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.hi);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
    cVar19 = __subtf3(pcVar8,pcVar10);
    (*param_2)[0] = (longdouble)cVar19;
    if (0x77 < (int)(uVar12 - (cVar19.hi._6_2_ & 0x7fff))) {
      __multf3(pcVar13,pcVar9);
      cVar20 = __subtf3(pcVar8,pcVar10);
      cVar19 = __multf3(pcVar13,pcVar9);
      cVar21 = __subtf3(pcVar8,pcVar10);
      __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar21.hi);
      __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
      cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi);
      (*param_2)[0] = (longdouble)cVar19;
    }
  }
  cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar20.hi);
  cVar19 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
LAB_140009534:
  *(compiler_rt_f128__struct_0_Abi__struct_1 *)(*param_2 + 1) = cVar19;
  return uVar6;
}

