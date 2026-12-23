
undefined1 log_f128(longdouble *param_1,longdouble *param_2)

{
  uint uVar1;
  uint uVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_comparef_Order cVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  ulonglong uVar8;
  int iVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  undefined8 uVar12;
  double dVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar16;
  
  pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2;
  pcVar7 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8);
  if ((((ulonglong)pcVar7 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    cVar4 = __cmptf2(pcVar6,pcVar7);
    if (cVar4 != eq) {
      param_2 = (longdouble *)&DAT_140027988;
      goto LAB_1400118d0;
    }
    cVar5 = __cmptf2(pcVar6,pcVar7);
    cVar4 = eq;
    if (cVar5 == eq) goto LAB_1400118d0;
  }
  cVar4 = __cmptf2(pcVar6,pcVar7);
  if (0 < (int)cVar4) {
    cVar4 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ce5e31fe0609358,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffee0fabfbc702a);
    if (((int)cVar4 < 0) && (cVar4 = __cmptf2(pcVar6,pcVar7), (int)cVar4 < 0)) {
      cVar15 = __subtf3(pcVar6,pcVar7);
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo;
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      cVar16 = __multf3(pcVar7,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi;
      pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo;
      cVar14 = __multf3(pcVar7,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      dVar13 = __trunctfdf2(pcVar11);
      __extenddftf2(dVar13 * (dVar13 * 2.0165671588771828e-07 + 8.975685507554772e-07) +
                    4.06901044977428e-06);
      __multf3(pcVar11,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x6ace1c146c6f5509,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fef3b13b13b0d27);
      __multf3(pcVar11,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x11eb1de500fc22ff,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff1745d1745d175);
      __multf3(pcVar11,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc710a5d434d9ab1a,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff3c71c71c71c71);
      __multf3(pcVar11,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x2492495c4a1e29d3,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff6249249249249);
      __multf3(pcVar11,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999999989792a1,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8999999999999);
      cVar16 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      dVar13 = __trunctfdf2(pcVar6);
      __extenddftf2(dVar13);
      __subtf3(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      dVar13 = __trunctfdf2(pcVar7);
      cVar14 = __extenddftf2(dVar13);
      __subtf3(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar15 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar15 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
    }
    else {
      if ((ulonglong)pcVar7 >> 0x30 == 0) {
        iVar9 = (int)LZCOUNT(pcVar7);
        if (pcVar7 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
          iVar9 = (int)LZCOUNT(pcVar6) + 0x40;
        }
        uVar8 = (ulonglong)pcVar6 >> 1;
        uVar1 = iVar9 + 0x71;
        uVar2 = uVar1 & 0x7f;
        pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((longlong)pcVar6 << ((ulonglong)uVar2 & 0x3f));
        iVar9 = -0x3ffe - uVar2;
        pcVar11 = pcVar10;
        pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if ((uVar1 & 0x40) == 0) {
          pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((longlong)pcVar7 << ((ulonglong)uVar2 & 0x3f) |
                    uVar8 >> ((ulonglong)~uVar1 & 0x3f));
          pcVar6 = pcVar10;
        }
      }
      else {
        pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)pcVar7 & 0xffffffffffff);
        iVar9 = (ushort)((ulonglong)pcVar7 >> 0x30) - 0x3fff;
      }
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((ulonglong)pcVar11 | 0x3fff000000000000);
      cVar4 = __cmptf2(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                              ((ulonglong)pcVar11 | 0x3fff000000000000));
      pcVar7 = pcVar6;
      if ((((ulonglong)pcVar10 ^ 0xffffffffffffffff) & 0x7ff8000000000000) == 0) {
        pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      pcVar3 = pcVar6;
      if (((ulonglong)pcVar11 & 0x7fff000000000000 | 0x3fff000000000000) != 0x7fff000000000000) {
        pcVar3 = pcVar7;
      }
      pcVar7 = pcVar6;
      if (cVar4 == eq) {
        pcVar7 = pcVar3;
      }
      cVar14 = roundq(pcVar7);
      __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __fixunstfdi((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo);
      cVar14 = __subtf3(pcVar6,pcVar10);
      cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __addtf3(pcVar6,pcVar10);
      cVar14 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      cVar14 = __multf3(pcVar6,pcVar11);
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi;
      pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      dVar13 = __trunctfdf2(pcVar7);
      __extenddftf2(dVar13 * 8.87792571878277e-05 + 0.00043402777776353004);
      __multf3(pcVar7,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x28947afbb870a773,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff6249249249249);
      __multf3(pcVar7,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x99999961a50beb22,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8999999999999);
      __multf3(pcVar7,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x555555555555d428,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffb555555555555);
      cVar14 = __multf3(pcVar6,pcVar11);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar16 = __floatsitf(iVar9);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
      cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar16 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __addtf3(pcVar6,pcVar11);
    }
    cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
    *param_1 = (longdouble)cVar14;
    return (char)cVar14.lo;
  }
  cVar4 = __getf2(pcVar6,pcVar7);
  param_2 = (longdouble *)&DAT_1400279b0;
  if (0x7fffffff < cVar4) {
    param_2 = (longdouble *)&DAT_140027988;
  }
LAB_1400118d0:
  uVar12 = *(undefined8 *)param_2;
  *(undefined8 *)((longlong)param_1 + 8) = *(undefined8 *)((longlong)param_2 + 8);
  *(undefined8 *)param_1 = uVar12;
  return (char)cVar4;
}

