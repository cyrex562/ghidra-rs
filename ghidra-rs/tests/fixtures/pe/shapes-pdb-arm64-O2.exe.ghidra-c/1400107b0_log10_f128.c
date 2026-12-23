
undefined1 log10_f128(longdouble *param_1,longdouble *param_2)

{
  uint uVar1;
  uint uVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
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
  
  pcVar5 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2;
  pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8);
  if ((((ulonglong)pcVar6 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    cVar3 = __cmptf2(pcVar5,pcVar6);
    if (cVar3 != eq) {
      param_2 = (longdouble *)&DAT_140027988;
      goto LAB_1400108e8;
    }
    cVar4 = __cmptf2(pcVar5,pcVar6);
    cVar3 = eq;
    if (cVar4 == eq) goto LAB_1400108e8;
  }
  cVar3 = __cmptf2(pcVar5,pcVar6);
  if (0 < (int)cVar3) {
    cVar3 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ce5e31fe0609358,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffee0fabfbc702a);
    if (((int)cVar3 < 0) && (cVar3 = __cmptf2(pcVar5,pcVar6), (int)cVar3 < 0)) {
      cVar14 = __subtf3(pcVar5,pcVar6);
      pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo;
      cVar15 = __multf3(pcVar6,pcVar10);
      pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi;
      pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo;
      cVar15 = __multf3(pcVar6,pcVar10);
      dVar13 = __trunctfdf2(pcVar11);
      __extenddftf2(dVar13 * (dVar13 * 8.757839894876786e-08 + 3.898090687230025e-07) +
                    1.7671487851436388e-06);
      __multf3(pcVar11,pcVar7);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xb0a95b2bbf1967a8,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fee11ac1e5a16d2);
      __multf3(pcVar11,pcVar7);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x13bb11e1461bee65,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff0436e526a7ec7);
      __multf3(pcVar11,pcVar7);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xe65458a748456555,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff28b4df2f3f047);
      __multf3(pcVar11,pcVar7);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x71550ca007cfb92e,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff4fc3fa615105c);
      __multf3(pcVar11,pcVar7);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x8288555f769f5ce8,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff763c62775250d);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      cVar15 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      dVar13 = __trunctfdf2(pcVar5);
      __extenddftf2(dVar13);
      __subtf3(pcVar5,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      dVar13 = __trunctfdf2(pcVar6);
      cVar15 = __extenddftf2(dVar13);
      pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi;
      pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo;
      __subtf3(pcVar5,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
      __multf3(pcVar11,pcVar7);
      cVar14 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __multf3(pcVar11,pcVar7);
      cVar14 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar15 = __multf3(pcVar11,pcVar7);
      cVar14 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __multf3(pcVar6,pcVar10);
      cVar16 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      cVar15 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      cVar15 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
    }
    else {
      if ((ulonglong)pcVar6 >> 0x30 == 0) {
        iVar9 = (int)LZCOUNT(pcVar6);
        if (pcVar6 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
          iVar9 = (int)LZCOUNT(pcVar5) + 0x40;
        }
        uVar8 = (ulonglong)pcVar5 >> 1;
        uVar1 = iVar9 + 0x71;
        uVar2 = uVar1 & 0x7f;
        pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((longlong)pcVar5 << ((ulonglong)uVar2 & 0x3f));
        iVar9 = -0x3ffe - uVar2;
        pcVar11 = pcVar10;
        pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if ((uVar1 & 0x40) == 0) {
          pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((longlong)pcVar6 << ((ulonglong)uVar2 & 0x3f) |
                    uVar8 >> ((ulonglong)~uVar1 & 0x3f));
          pcVar5 = pcVar10;
        }
      }
      else {
        pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((ulonglong)pcVar6 & 0xffffffffffff);
        iVar9 = (ushort)((ulonglong)pcVar6 >> 0x30) - 0x3fff;
      }
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((ulonglong)pcVar11 | 0x3fff000000000000);
      cVar3 = __cmptf2(pcVar5,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                              ((ulonglong)pcVar11 | 0x3fff000000000000));
      pcVar6 = pcVar5;
      if ((((ulonglong)pcVar10 ^ 0xffffffffffffffff) & 0x7ff8000000000000) == 0) {
        pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      pcVar7 = pcVar5;
      if (((ulonglong)pcVar11 & 0x7fff000000000000 | 0x3fff000000000000) != 0x7fff000000000000) {
        pcVar7 = pcVar6;
      }
      pcVar6 = pcVar5;
      if (cVar3 == eq) {
        pcVar6 = pcVar7;
      }
      cVar14 = roundq(pcVar6);
      __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __fixunstfdi((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo);
      cVar14 = __subtf3(pcVar5,pcVar10);
      cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __addtf3(pcVar5,pcVar10);
      cVar14 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      pcVar11 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi;
      pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      cVar14 = __multf3(pcVar5,pcVar11);
      pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo;
      dVar13 = __trunctfdf2(pcVar6);
      __extenddftf2(dVar13 * 3.8556341504143176e-05 + 0.000188495868875432);
      __multf3(pcVar6,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x784bbb08d2dbfdf0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff4fc3fa615105c);
      __multf3(pcVar6,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x8288552edd595489,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff763c62775250d);
      __multf3(pcVar6,pcVar10);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xecc6f1cf8e3fffc3,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffa287a7636f435);
      cVar14 = __multf3(pcVar5,pcVar11);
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
      cVar16 = __multf3(pcVar5,pcVar11);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar16.hi);
    }
    cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
    *param_1 = (longdouble)cVar14;
    return (char)cVar14.lo;
  }
  cVar3 = __getf2(pcVar5,pcVar6);
  param_2 = (longdouble *)&DAT_1400279b0;
  if (0x7fffffff < cVar3) {
    param_2 = (longdouble *)&DAT_140027988;
  }
LAB_1400108e8:
  uVar12 = *(undefined8 *)param_2;
  *(undefined8 *)((longlong)param_1 + 8) = *(undefined8 *)((longlong)param_2 + 8);
  *(undefined8 *)param_1 = uVar12;
  return (char)cVar3;
}

