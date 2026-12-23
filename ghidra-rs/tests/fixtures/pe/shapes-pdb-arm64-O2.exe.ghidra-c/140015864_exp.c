
undefined1 exp(longdouble *param_1,longdouble *param_2)

{
  uint uVar1;
  longdouble *plVar2;
  byte bVar3;
  compiler_rt_comparef_Order cVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  double dVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar15;
  undefined8 local_90;
  undefined8 uStack_88;
  compiler_rt_f128__struct_0_Abi__struct_1 local_80;
  
  pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2;
  pcVar7 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8);
  if ((((ulonglong)pcVar7 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
    cVar4 = __cmptf2(pcVar6,pcVar7);
    if (cVar4 == eq) {
      plVar2 = (longdouble *)&DAT_1400267d8;
      if (-1 < (longlong)pcVar7) {
        plVar2 = param_2;
      }
      uStack_88 = *(undefined8 *)((longlong)plVar2 + 8);
      local_90 = *(undefined8 *)plVar2;
    }
    else {
      uStack_88 = 0x7fff800000000000;
      local_90 = 0;
    }
  }
  else {
    cVar4 = __getf2(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                           ((ulonglong)pcVar7 & 0x7fffffffffffffff));
    if ((int)cVar4 < 1) {
      cVar4 = __cmptf2(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)
                              ((ulonglong)pcVar7 & 0x7fffffffffffffff));
      if ((int)cVar4 < 0) {
        cVar11 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                          (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
        *param_1 = (longdouble)cVar11;
        return (char)cVar11.lo;
      }
      cVar11 = __multf3(pcVar6,pcVar7);
      cVar11 = roundq((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo);
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo;
      uVar5 = __fixtfsi(pcVar6);
      uVar1 = uVar5 & 0x3f;
      __multf3(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.hi);
      cVar12 = __subtf3(*(compiler_rt_f128__struct_0_Abi__struct_1 **)param_2,
                        *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)param_2 + 8));
      cVar11 = __multf3(pcVar6,(compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.hi);
      cVar13 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
      pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
      dVar10 = __trunctfdf2(pcVar6);
      cVar13 = __multf3(pcVar6,pcVar8);
      pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi;
      pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
      __multf3(pcVar6,pcVar8);
      cVar13 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x6c17884f18399451,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff56c16c16c16c1);
      __multf3(pcVar6,pcVar8);
      cVar14 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555553d71c43,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffa555555555555);
      __multf3(pcVar6,pcVar8);
      cVar15 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x1,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe000000000000);
      __extenddftf2(dVar10 * 2.7557319223981314e-06 + 2.4801587301583375e-05 +
                    dVar10 * dVar10 * (dVar10 * 2.505212251285768e-08 + 2.7557334529014434e-07));
      __multf3(pcVar7,pcVar9);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
      __multf3(pcVar7,pcVar9);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
      __multf3(pcVar7,pcVar9);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar15.hi);
      __multf3(pcVar7,pcVar9);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
      pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)&exp2_tab[uVar1].hi;
      pcVar8 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)&exp2_tab[uVar1].hi + 8);
      pcVar7 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)&exp2_tab[uVar1].lo;
      pcVar9 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)((longlong)&exp2_tab[uVar1].lo + 8);
      cVar11 = __addtf3(pcVar6,pcVar8);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar11.hi);
      __addtf3(pcVar7,pcVar9);
      local_80 = __addtf3(pcVar6,pcVar8);
      bVar3 = ldexp__func_45((longdouble *)&local_90,(longdouble *)&local_80,(int)uVar5 >> 6);
      cVar4 = (compiler_rt_comparef_Order)bVar3;
    }
    else {
      if ((longlong)pcVar7 < 0) {
        *(undefined8 *)param_1 = 0;
        *(undefined8 *)((longlong)param_1 + 8) = 0;
        return (char)cVar4;
      }
      uStack_88 = 0x7fff000000000000;
      local_90 = 0;
    }
  }
  *(undefined8 *)((longlong)param_1 + 8) = uStack_88;
  *(undefined8 *)param_1 = local_90;
  return (char)cVar4;
}

