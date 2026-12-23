
undefined1 tanq(longdouble *param_1,longdouble *param_2,longdouble *param_3,int param_4)

{
  ulonglong uVar1;
  undefined8 *puVar2;
  compiler_rt_comparef_Order cVar3;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x4;
  int in_w5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  undefined8 uVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar14;
  uint local_a4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_98;
  undefined8 auStack_80 [2];
  undefined8 local_70 [2];
  
  cVar12.hi = (ulong64)param_3;
  cVar12.lo = (ulong64)param_2;
  local_98 = (compiler_rt_f128__struct_0_Abi__struct_1 *)(ulonglong)(uint)param_4;
  cVar3 = __getf2((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                  (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)param_3 & 0x7fffffffffffffff));
  if ((int)cVar3 < 0) {
    local_a4 = 0;
  }
  else {
    cVar4 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                     (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
    local_a4 = cVar4 >> 0x1f;
    cVar12 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x8469898cc51701b8,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe921fb54442d1);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa67cc74020bbea60,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3f8bcd129024e088);
    cVar12 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
    local_98 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    in_x4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi;
  pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo;
  cVar12 = __multf3(pcVar9,pcVar10);
  pcVar7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi;
  pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo;
  cVar12 = __multf3(pcVar5,pcVar7);
  pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi;
  pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo;
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe1a92fc98c2955);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xa000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe294c0668da786);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x2000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe2dc6c702a0526);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe49baa1b122321);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9a520f98f50081fc,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe72f3190f4718a);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xe0bdd701057dfe3,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe9cd2a5a292b18);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x13df38d0fbc00267,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec5ef2daf21d11);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc81be49eff7afd50,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fef0b132d39f055);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xed942dfdc518d6c,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff1967e18afcb18);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x477dfcf726649efe,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff4355824803674);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xfb5fed8e84e27b37,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff6d6d3d0e157dd);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9f32d6bbe09d8bcd,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff9664f4882c10f);
  __multf3(pcVar6,pcVar8);
  cVar12 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x1111111111111eb5,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffc111111111111);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x8000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe22e763b884526);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x6000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe19ecef3569ebb);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x9000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe307385dfb2452);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x8000000000000000,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe5e8a759297793);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc01a31d0a6f7d518,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe875c7357d0298);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x4988cdaa04c96626,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3feb1c77d6eac023);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfa2fbc1059d90b6,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fedb0f72d33eff7);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5bc7e2aa79b9f2cd,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff0497d8eea21e9);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x6e0aceb716f614c2,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff2f57d7734d165);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x2b5fce9ee7c2c92e,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff57da36452b75e);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xc8f5b4f5762322ee,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8226e355e6c23);
  __multf3(pcVar6,pcVar8);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xba1ba1ba1b694cd6,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffaba1ba1ba1ba1);
  __multf3(pcVar5,pcVar7);
  cVar13 = __multf3(pcVar5,pcVar7);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
  cVar12 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
  __multf3(pcVar5,pcVar7);
  cVar12 = __addtf3(local_98,in_x4);
  __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x5555555555555553,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffd555555555555);
  cVar12 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
  cVar13 = __addtf3(pcVar9,pcVar10);
  pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi;
  pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
  if ((int)cVar3 < 0) {
    if (in_w5 == 0) {
      *param_1 = (longdouble)cVar13;
    }
    else {
      cVar13 = __addtf3(pcVar5,pcVar6);
      cVar13 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
      __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
      __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
      cVar12 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfff000000000000);
      cVar13 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
      cVar13 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi;
      pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo;
      __multf3(pcVar5,pcVar6);
      cVar13 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff000000000000);
      __multf3(pcVar5,pcVar6);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
      cVar12 = __addtf3(pcVar5,pcVar6);
      pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo;
      *param_1 = (longdouble)cVar12;
    }
  }
  else {
    cVar13 = __floatsitf(in_w5 * -2 + 1);
    cVar14 = __multf3(pcVar5,pcVar6);
    __addtf3(pcVar5,pcVar6);
    __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar14.hi);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.hi);
    __addtf3(pcVar9,pcVar10);
    __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4000000000000000);
    cVar12 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar13.hi);
    pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar12.lo;
    uVar1 = cVar12.hi ^ 0x8000000000000000;
    puVar2 = auStack_80;
    if (local_a4 == 0) {
      uVar1 = cVar12.hi;
      puVar2 = local_70;
    }
    *puVar2 = pcVar5;
    puVar2[1] = uVar1;
    uVar11 = *puVar2;
    *(undefined8 *)((longlong)param_1 + 8) = puVar2[1];
    *(undefined8 *)param_1 = uVar11;
  }
  return (char)pcVar5;
}

