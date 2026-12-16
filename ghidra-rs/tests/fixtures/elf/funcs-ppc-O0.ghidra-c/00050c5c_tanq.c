
void tanq(i32 odd)

{
  compiler_rt_comparef_Order cVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__;
  compiler_rt_f128__struct_0_Abi__struct_1 **ppcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r6;
  undefined4 uVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r7;
  undefined4 in__r8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r10;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar13;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  int in_stack_00000010;
  uint local_9c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_98;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_84;
  undefined4 local_74;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_70;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_6c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_68;
  undefined4 local_64;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_60;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_5c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_58;
  undefined4 local_54;
  uint local_4c;
  
                    /* Unresolved local var: f128 x@[???]
                       Unresolved local var: f64 T39@[???]
                       Unresolved local var: f64 T41@[???]
                       Unresolved local var: f64 T43@[???]
                       Unresolved local var: f64 T45@[???]
                       Unresolved local var: f64 T47@[???]
                       Unresolved local var: f64 T49@[???]
                       Unresolved local var: f64 T51@[???]
                       Unresolved local var: f64 T53@[???]
                       Unresolved local var: f64 T55@[???]
                       Unresolved local var: f64 T57@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: i8 sign@[???]
                       Unresolved local var: f128 w@[???]
                       Unresolved local var: f128 v@[???] */
  local_4c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  cVar1 = __getf2((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)in__r5 & 0x7fffffff),in__r6);
  bVar13 = (lt < cVar1) << 2;
  if (lt < cVar1) {
    cVar1 = __cmptf2(in__r5,in__r6);
    local_9c = (uint)cVar1 >> 0x1f;
    in__r6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb54442d1;
    in__r7 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8469898c;
    local_74 = 0xc51701b8;
    pcVar2 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffe921f,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0xb54442d1,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8469898c);
    __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3f8bcd12,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x9024e088,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa67cc740);
    in__r5 = __addtf3(pcVar2,in__r6,in__r7);
    in__r9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    local_98 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    local_84 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
  else {
    local_9c = 0;
    local_98 = in_stack_00000008;
    local_84 = in__r10;
    local_74 = in__r8;
  }
  pcVar6 = in__r6;
  pcVar7 = in__r7;
  pcVar3 = __multf3(in__r5,in__r6,in__r7);
  pcVar2 = pcVar6;
  pcVar11 = pcVar7;
  pcVar4 = __multf3(pcVar3,pcVar6,pcVar7);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe1a92f,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc98c2955,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe294c0,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x668da786,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa0000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe2dc6c,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x702a0526,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x20000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe49baa,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1b122321,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x90000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe72f31,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x90f4718a,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x9a520f98);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe9cd2a,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x5a292b18,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xe0bdd70);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fec5ef2,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xdaf21d11,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x13df38d0);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fef0b13,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2d39f055,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc81be49e);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff1967e,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x18afcb18,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xed942df);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff43558,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x24803674,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x477dfcf7);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff6d6d3,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xd0e157dd,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xfb5fed8e);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff9664f,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4882c10f,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x9f32d6bb);
  __multf3(pcVar4,pcVar2,pcVar11);
  pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111;
  pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111;
  pcVar5 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffc1111,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111,
                    (compiler_rt_f128__struct_0_Abi__struct_1 *)0x11111111);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe22e76,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x3b884526,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x80000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfe19ece,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xf3569ebb,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x60000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe30738,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x5dfb2452,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x90000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe5e8a7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x59297793,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x80000000);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fe875c7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x357d0298,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc01a31d0);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3feb1c77,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xd6eac023,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x4988cdaa);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fedb0f7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2d33eff7,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfa2fbc1);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff0497d,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x8eea21e9,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x5bc7e2aa);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff2f57d,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7734d165,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x6e0aceb7);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff57da3,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x6452b75e,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x2b5fce9e);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ff8226e,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x355e6c23,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xc8f5b4f5);
  __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffaba1b,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xa1ba1ba1,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0xba1ba1ba);
  __multf3(pcVar3,pcVar6,pcVar7);
  pcVar2 = pcVar6;
  pcVar11 = pcVar7;
  pcVar4 = __multf3(pcVar3,pcVar6,pcVar7);
  __addtf3(pcVar5,pcVar10,pcVar8);
  pcVar4 = __multf3(pcVar4,pcVar2,pcVar11);
  __addtf3(pcVar4,pcVar2,pcVar11);
  __multf3(pcVar3,pcVar6,pcVar7);
  pcVar2 = __addtf3(in__r9,local_84,local_98);
  __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3ffd5555,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555,
           (compiler_rt_f128__struct_0_Abi__struct_1 *)0x55555555);
  pcVar6 = __addtf3(pcVar2,local_84,local_98);
  pcVar2 = in__r6;
  pcVar11 = in__r7;
  pcVar7 = __addtf3(in__r5,in__r6,in__r7);
  if ((bool)(bVar13 >> 2 & 1)) {
    pcVar5 = pcVar2;
    pcVar10 = pcVar11;
    pcVar8 = __floatsitf((compiler_rt_f128__struct_0_Abi__struct_1 *)(in_stack_00000010 * -2 + 1),
                         (i32)pcVar2);
    pcVar3 = pcVar2;
    pcVar4 = pcVar11;
    __return_storage_ptr__ = __multf3(pcVar7,pcVar2,pcVar11);
    __addtf3(pcVar7,pcVar2,pcVar11);
    __divtf3(__return_storage_ptr__,pcVar3,pcVar4);
    __subtf3(pcVar6,local_84,local_98);
    __addtf3(in__r5,in__r6,in__r7);
    __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x40000000,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
             (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    local_60 = __subtf3(pcVar8,pcVar5,pcVar10);
    if (local_9c == 0) {
      ppcVar9 = &local_60;
      local_5c = pcVar5;
      local_58 = pcVar10;
      local_54 = local_74;
    }
    else {
      local_68 = pcVar10;
      local_64 = local_74;
      local_6c = pcVar5;
      local_70 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_60 ^ 0x80000000);
      ppcVar9 = &local_70;
    }
    pcVar2 = ppcVar9[2];
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 0xc) = ppcVar9[3];
    pcVar11 = ppcVar9[1];
    pcVar6 = *ppcVar9;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 8) = pcVar2;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 4) = pcVar11;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)odd = pcVar6;
  }
  else if (in_stack_00000010 == 0) {
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)odd = pcVar7;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 4) = pcVar2;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 8) = pcVar11;
    *(undefined4 *)(odd + 0xc) = local_74;
  }
  else {
    pcVar7 = __addtf3(pcVar7,pcVar2,pcVar11);
    pcVar7 = __subtf3(pcVar7,pcVar2,pcVar11);
    __subtf3(pcVar7,pcVar2,pcVar11);
    __subtf3(pcVar6,local_84,local_98);
    pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    pcVar10 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    uVar12 = 0;
    pcVar6 = __divtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0xbfff0000,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    pcVar2 = pcVar4;
    pcVar11 = pcVar10;
    pcVar7 = __addtf3(pcVar6,pcVar4,pcVar10);
    pcVar7 = __subtf3(pcVar7,pcVar2,pcVar11);
    __multf3(pcVar7,pcVar2,pcVar11);
    pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    pcVar3 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x3fff0000,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    __multf3(pcVar7,pcVar2,pcVar11);
    __addtf3(pcVar3,pcVar5,pcVar8);
    __multf3(pcVar6,pcVar4,pcVar10);
    pcVar6 = __addtf3(pcVar7,pcVar2,pcVar11);
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 4) = pcVar2;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)odd = pcVar6;
    *(undefined4 *)(odd + 0xc) = uVar12;
    *(compiler_rt_f128__struct_0_Abi__struct_1 **)(odd + 8) = pcVar11;
  }
  return;
}

