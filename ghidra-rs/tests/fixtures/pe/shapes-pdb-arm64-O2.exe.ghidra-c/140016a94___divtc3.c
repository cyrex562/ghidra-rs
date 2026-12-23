
undefined1
__divtc3(compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *param_1,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_2,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_3,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_4,
        compiler_rt_f128__struct_0_Abi__struct_1 *param_5)

{
  int iVar1;
  ulonglong uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar5;
  undefined1 auVar6 [16];
  compiler_rt_comparef_Order cVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x5;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x6;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x7;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x8;
  ulonglong uVar9;
  ulong64 *puVar10;
  uint uVar11;
  ulong64 *puVar12;
  ulong64 *puVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar17;
  int local_15c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_118 [2];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_108;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_100;
  longdouble local_f8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_e8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_e0;
  compiler_rt_f128__struct_0_Abi__struct_1 local_d8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_c0;
  compiler_rt_f128__struct_0_Abi__struct_1 local_b8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_a0;
  ulong64 local_98;
  ulong64 local_90;
  ulong64 local_88;
  ulong64 uStack_80;
  ulong64 uStack_78;
  ulong64 auStack_70 [2];
  
  cVar14 = fmaxq(param_5,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                         ((ulonglong)in_x5 & 0x7fffffffffffffff));
  cVar14.lo = cVar14.lo;
  uVar11 = cVar14.hi._6_2_ & 0x7fff;
  uVar9 = cVar14.hi & 0x7fffffffffffffff;
  if (uVar11 == 0x7fff) {
    local_15c = -0x80000000;
    if (0x8000ffffffffffff < ~uVar9 ||
        CARRY8(~uVar9 + 0x7fff000000000000,(ulonglong)(cVar14.lo == 0))) {
      local_15c = 0x7fffffff;
    }
    if (1 < local_15c + 0x80000001U) goto LAB_140016b94;
LAB_140016b70:
    iVar1 = 0;
    local_108 = param_5;
  }
  else if ((cVar14.hi._6_2_ & 0x7fff) == 0) {
    if (cVar14.lo != 0 || uVar9 != 0) {
      iVar1 = (int)LZCOUNT(uVar9);
      if (uVar9 == 0) {
        iVar1 = (int)LZCOUNT(cVar14.lo) + 0x40;
      }
      local_15c = -iVar1 + -0x3fef;
      uVar11 = -iVar1 + 0x7fffc012;
      goto joined_r0x000140016b90;
    }
    iVar1 = 0;
    local_15c = -0x80000000;
    local_108 = param_5;
  }
  else {
    local_15c = uVar11 - 0x3fff;
    uVar11 = uVar11 + 0x7fffc002;
joined_r0x000140016b90:
    if (uVar11 < 2) goto LAB_140016b70;
LAB_140016b94:
    local_118[0] = param_5;
    ldexp__func_45((longdouble *)&local_108,(longdouble *)local_118,-local_15c);
    ldexp__func_45((longdouble *)&local_e8,&local_f8,-local_15c);
    in_x7 = pcStack_e0;
    in_x6 = local_e8;
    in_x5 = pcStack_100;
    iVar1 = local_15c;
  }
  cVar14 = __multf3(local_108,in_x5);
  __multf3(in_x6,in_x7);
  cVar15 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
  cVar14 = __multf3(&param_1->real,param_2);
  __multf3(param_3,param_4);
  cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
  local_d8 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
  ldexp__func_45((longdouble *)&local_c8,(longdouble *)&local_d8,-iVar1);
  cVar14.hi = (ulong64)pcStack_c0;
  cVar14.lo = (ulong64)local_c8;
  cVar5.hi = (ulong64)pcStack_c0;
  cVar5.lo = (ulong64)local_c8;
  cVar4.hi = (ulong64)pcStack_c0;
  cVar4.lo = (ulong64)local_c8;
  cVar17.hi = (ulong64)pcStack_c0;
  cVar17.lo = (ulong64)local_c8;
  cVar16 = __multf3(param_3,param_4);
  __multf3(&param_1->real,param_2);
  cVar16 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
  local_b8 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
  ldexp__func_45((longdouble *)&local_a8,(longdouble *)&local_b8,-iVar1);
  cVar7 = __cmptf2(local_c8,pcStack_c0);
  if ((cVar7 == eq) || (cVar7 = __cmptf2(local_a8,pcStack_a0), cVar7 == eq)) {
    auVar6._8_8_ = 0;
    auVar6._0_8_ = pcStack_a0;
    cVar15 = (compiler_rt_f128__struct_0_Abi__struct_1)(auVar6 << 0x40);
    puVar10 = &uStack_80;
    puVar12 = &uStack_78;
    puVar13 = auStack_70;
    goto LAB_1400170b4;
  }
  cVar7 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
  if ((cVar7 == eq) &&
     ((cVar7 = __cmptf2(&param_1->real,param_2), cVar7 == eq ||
      (cVar7 = __cmptf2(param_3,param_4), cVar7 == eq)))) {
    cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((ulonglong)in_x5 & 0x8000000000000000 | 0x7fff000000000000));
    pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
             ((ulonglong)in_x5 & 0x8000000000000000 | 0x7fff000000000000);
  }
  else {
    uVar9 = (ulonglong)cVar7;
    cVar3.hi = (ulong64)pcStack_a0;
    cVar3.lo = uVar9;
    cVar16.hi = (ulong64)pcStack_a0;
    cVar16.lo = uVar9;
    cVar15.hi = (ulong64)pcStack_a0;
    cVar15.lo = uVar9;
    uVar9 = (ulonglong)param_2 & 0x7fffffffffffffff ^ 0x7fff000000000000;
    if (param_1 == (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)0x0 && uVar9 == 0)
    {
      if ((((ulonglong)in_x5 ^ 0xffffffffffffffff) & 0x7fff000000000000) != 0) {
LAB_140016dec:
        if ((((ulonglong)in_x7 ^ 0xffffffffffffffff) & 0x7fff000000000000) != 0) {
          uVar2 = 0x3fff000000000000;
          if (param_1 != (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)0x0 ||
              uVar9 != 0) {
            uVar2 = 0;
          }
          uVar9 = 0x3fff000000000000;
          if (param_3 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
              ((ulonglong)param_4 & 0x7fffffffffffffff) != 0x7fff000000000000) {
            uVar9 = 0;
          }
          cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)
                            (uVar2 | (ulonglong)param_2 & 0x8000000000000000));
          __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)
                   (uVar9 | (ulonglong)param_4 & 0x8000000000000000));
          __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
          cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff000000000000);
          cVar17 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)
                            (uVar9 | (ulonglong)param_4 & 0x8000000000000000));
          __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)
                   (uVar2 | (ulonglong)param_2 & 0x8000000000000000));
          __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
          pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff000000000000;
          goto LAB_14001709c;
        }
      }
    }
    else if ((param_3 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
              ((ulonglong)param_4 & 0x7fffffffffffffff) == 0x7fff000000000000) &&
            (((ulonglong)in_x5 & 0x7fff000000000000) != 0x7fff000000000000)) goto LAB_140016dec;
    puVar13 = auStack_70;
    puVar10 = &uStack_80;
    puVar12 = &uStack_78;
    cVar14 = cVar17;
    if (((local_15c != 0x7fffffff) ||
        (cVar15 = cVar16, cVar14 = cVar4,
        ((ulonglong)param_2 & 0x7fff000000000000) == 0x7fff000000000000)) ||
       (cVar15 = cVar3, cVar14 = cVar5,
       ((ulonglong)param_4 & 0x7fff000000000000) == 0x7fff000000000000)) goto LAB_1400170b4;
    cVar14 = __multf3(&param_1->real,param_2);
    __multf3(param_3,param_4);
    __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
    cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    cVar17 = __multf3(param_3,param_4);
    __multf3(&param_1->real,param_2);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
    pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
LAB_14001709c:
  cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,pcVar8);
  local_a8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo;
  puVar10 = &local_98;
  puVar12 = &local_90;
  puVar13 = &local_88;
LAB_1400170b4:
  *puVar10 = cVar15.hi;
  *puVar13 = cVar14.hi;
  *puVar12 = (ulong64)local_a8;
  *in_x8 = cVar14;
  in_x8[1].lo = (ulong64)local_a8;
  in_x8[1].hi = cVar15.hi;
  return (char)cVar15.lo;
}

