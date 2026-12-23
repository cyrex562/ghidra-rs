
void tanx(f80 *x_,f80 *y_,i32 odd)

{
  byte bVar1;
  byte bVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  compiler_rt_comparef_Order cVar6;
  undefined4 *puVar7;
  compiler_rt_f80__struct_2_Abi *a;
  compiler_rt_f80__struct_2_Abi *pcVar8;
  int in__r6;
  compiler_rt_f80__struct_2_Abi *a_00;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar9;
  byte in_cr3;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  uint local_4e4;
  compiler_rt_f80__struct_2_Abi *local_470;
  compiler_rt_f80__struct_2_Abi local_450;
  undefined1 local_440 [16];
  compiler_rt_f80__struct_2_Abi *local_430 [4];
  compiler_rt_f80__struct_2_Abi local_420;
  compiler_rt_f80__struct_2_Abi local_410;
  undefined1 local_400 [16];
  compiler_rt_f80__struct_2_Abi *local_3f0 [4];
  compiler_rt_f80__struct_2_Abi *local_3e0 [4];
  compiler_rt_f80__struct_2_Abi local_3d0;
  undefined1 local_3c0 [16];
  compiler_rt_f80__struct_2_Abi local_3b0;
  undefined1 local_3a0 [16];
  compiler_rt_f80__struct_2_Abi *local_390 [4];
  compiler_rt_f80__struct_2_Abi *local_380 [4];
  compiler_rt_f80__struct_2_Abi *local_370 [3];
  byte local_363;
  compiler_rt_f80__struct_2_Abi *local_360 [3];
  byte local_353;
  compiler_rt_f80__struct_2_Abi *local_350 [3];
  byte local_343;
  compiler_rt_f80__struct_2_Abi local_340;
  compiler_rt_f80__struct_2_Abi local_330;
  compiler_rt_f80__struct_2_Abi *local_320 [3];
  byte local_311;
  compiler_rt_f80__struct_2_Abi *local_310 [3];
  byte local_303;
  compiler_rt_f80__struct_2_Abi *local_300;
  undefined4 local_2fc;
  u16 local_2f8;
  undefined1 local_2f6;
  undefined1 local_2f5;
  undefined1 local_2f4;
  byte local_2f3;
  undefined1 local_2f2;
  undefined1 local_2f1;
  compiler_rt_f80__struct_2_Abi *local_2f0 [3];
  byte local_2e3;
  undefined1 local_2e0 [16];
  compiler_rt_f80__struct_2_Abi *local_2d0 [4];
  undefined1 local_2c0 [16];
  compiler_rt_f80__struct_2_Abi local_2b0;
  compiler_rt_f80__struct_2_Abi *local_2a0 [3];
  byte local_293;
  undefined1 local_290 [16];
  compiler_rt_f80__struct_2_Abi *local_280 [4];
  compiler_rt_f80__struct_2_Abi local_270;
  undefined1 local_260 [16];
  compiler_rt_f80__struct_2_Abi *local_250 [4];
  undefined1 local_240 [16];
  compiler_rt_f80__struct_2_Abi *local_230 [4];
  undefined1 local_220 [16];
  compiler_rt_f80__struct_2_Abi *local_210 [4];
  undefined1 local_200 [16];
  compiler_rt_f80__struct_2_Abi *local_1f0 [4];
  undefined1 local_1e0 [16];
  compiler_rt_f80__struct_2_Abi *local_1d0 [4];
  undefined1 local_1c0 [16];
  compiler_rt_f80__struct_2_Abi *local_1b0 [4];
  compiler_rt_f80__struct_2_Abi *local_1a0 [3];
  byte local_193;
  compiler_rt_f80__struct_2_Abi *local_190 [4];
  undefined1 local_180 [16];
  compiler_rt_f80__struct_2_Abi *local_170 [4];
  undefined1 local_160 [16];
  compiler_rt_f80__struct_2_Abi *local_150 [4];
  undefined1 local_140 [16];
  compiler_rt_f80__struct_2_Abi *local_130 [4];
  undefined1 local_120 [16];
  compiler_rt_f80__struct_2_Abi *local_110 [4];
  undefined1 local_100 [16];
  compiler_rt_f80__struct_2_Abi *local_f0 [4];
  undefined1 local_e0 [16];
  compiler_rt_f80__struct_2_Abi *local_d0 [4];
  compiler_rt_f80__struct_2_Abi *local_c0 [4];
  compiler_rt_f80__struct_2_Abi *local_b0 [3];
  byte local_a3;
  compiler_rt_f80__struct_2_Abi *local_a0 [2];
  byte local_95;
  byte local_93;
  undefined1 local_90 [16];
  compiler_rt_f80__struct_2_Abi *local_80 [4];
  undefined4 local_70;
  undefined4 local_6c;
  ushort local_68;
  undefined4 local_60;
  undefined4 local_5c;
  ushort local_58;
  undefined1 local_56;
  undefined1 local_55;
  undefined1 local_54;
  undefined1 local_53;
  undefined1 local_52;
  undefined1 local_51;
  uint local_4c;
  
                    /* Unresolved local var: f64 T9@[???]
                       Unresolved local var: f64 T11@[???]
                       Unresolved local var: f64 T13@[???]
                       Unresolved local var: f64 T15@[???]
                       Unresolved local var: f64 T17@[???]
                       Unresolved local var: f64 T19@[???]
                       Unresolved local var: f64 T21@[???]
                       Unresolved local var: f64 T23@[???]
                       Unresolved local var: f64 T25@[???]
                       Unresolved local var: f64 T27@[???]
                       Unresolved local var: f64 T29@[???]
                       Unresolved local var: f64 T31@[???]
                       Unresolved local var: f64 T33@[???]
                       Unresolved local var: f80 x@[???]
                       Unresolved local var: f80 y@[???]
                       Unresolved local var: i8 sign@[???]
                       Unresolved local var: f80 w@[???]
                       Unresolved local var: f80 v@[???] */
  local_4c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  pcVar8 = *(compiler_rt_f80__struct_2_Abi **)((int)y_ + 4);
  a_00 = *(compiler_rt_f80__struct_2_Abi **)y_;
  bVar1 = *(byte *)((int)y_ + 0xb);
  bVar2 = *(byte *)((int)y_ + 0xd);
  local_470 = *(compiler_rt_f80__struct_2_Abi **)odd;
  a = pcVar8;
  cVar6 = __gexf2(a_00,pcVar8);
  bVar9 = (lt < cVar6) << 2;
  if (lt < cVar6) {
    cVar6 = __cmpxf2(a_00,pcVar8);
    local_4e4 = (uint)cVar6 >> 0x1f;
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_80,(compiler_rt_f80__struct_2_Abi *)0xc90f0000,
             (compiler_rt_f80__struct_2_Abi *)0xc90fdaa2);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_90,local_470,
             (compiler_rt_f80__struct_2_Abi *)0xece675d1);
    a = (compiler_rt_f80__struct_2_Abi *)local_90._4_4_;
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_a0,
             (compiler_rt_f80__struct_2_Abi *)local_90._4_4_,local_80[0]);
    local_470 = (compiler_rt_f80__struct_2_Abi *)0x0;
    a_00 = local_a0[0];
    bVar2 = local_93;
    bVar1 = local_95;
  }
  else {
    local_4e4 = 0;
  }
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_b0,a,a_00);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_c0,a,local_b0[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_d0,(compiler_rt_f80__struct_2_Abi *)0x9c1aa1b6,
           local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_e0,local_d0[0],
           (compiler_rt_f80__struct_2_Abi *)0x835ac8a0);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_f0,(compiler_rt_f80__struct_2_Abi *)local_e0._4_4_
           ,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_100,local_f0[0],
           (compiler_rt_f80__struct_2_Abi *)0x97af2b1f);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_110,
           (compiler_rt_f80__struct_2_Abi *)local_100._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_120,local_110[0],
           (compiler_rt_f80__struct_2_Abi *)0xcbbf7e13);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_130,
           (compiler_rt_f80__struct_2_Abi *)local_120._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_140,local_130[0],
           (compiler_rt_f80__struct_2_Abi *)0x9aac9ac3);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_150,
           (compiler_rt_f80__struct_2_Abi *)local_140._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_160,local_150[0],
           (compiler_rt_f80__struct_2_Abi *)0xeb69e8c2);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_170,
           (compiler_rt_f80__struct_2_Abi *)local_160._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_180,local_170[0],
           (compiler_rt_f80__struct_2_Abi *)0xb327a441);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_190,
           (compiler_rt_f80__struct_2_Abi *)local_180._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_1a0,local_190[0],
           (compiler_rt_f80__struct_2_Abi *)0x88888888);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1b0,(compiler_rt_f80__struct_2_Abi *)0xdad5f79d,
           local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_1c0,local_1b0[0],
           (compiler_rt_f80__struct_2_Abi *)0xa2606c06);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1d0,
           (compiler_rt_f80__struct_2_Abi *)local_1c0._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_1e0,local_1d0[0],
           (compiler_rt_f80__struct_2_Abi *)0xa13ad04d);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_1f0,
           (compiler_rt_f80__struct_2_Abi *)local_1e0._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_200,local_1f0[0],
           (compiler_rt_f80__struct_2_Abi *)0xfab12101);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_210,
           (compiler_rt_f80__struct_2_Abi *)local_200._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_220,local_210[0],
           (compiler_rt_f80__struct_2_Abi *)0xbed1aa55);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_230,
           (compiler_rt_f80__struct_2_Abi *)local_220._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_240,local_230[0],
           (compiler_rt_f80__struct_2_Abi *)0x91371aae);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_250,
           (compiler_rt_f80__struct_2_Abi *)local_240._4_4_,local_c0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_260,local_250[0],
           (compiler_rt_f80__struct_2_Abi *)0xdd0dd0dd);
  __mulxf3(&local_270,(compiler_rt_f80__struct_2_Abi *)local_260._4_4_,local_b0[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_280,(compiler_rt_f80__struct_2_Abi *)(uint)bVar1,
           local_b0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_290,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_193,local_1a0[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2a0,
           (compiler_rt_f80__struct_2_Abi *)local_290._4_4_,local_280[0]);
  __addxf3(&local_2b0,(compiler_rt_f80__struct_2_Abi *)(uint)local_293,local_2a0[0]);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2c0,
           (compiler_rt_f80__struct_2_Abi *)(uint)local_a3,local_b0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_2d0,
           (compiler_rt_f80__struct_2_Abi *)local_2c0._4_4_,local_470);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_2e0,local_280[0],
           (compiler_rt_f80__struct_2_Abi *)0xaaaaaaaa);
  __addxf3((compiler_rt_f80__struct_2_Abi *)local_2f0,
           (compiler_rt_f80__struct_2_Abi *)local_2e0._4_4_,local_2d0[0]);
  __addxf3((compiler_rt_f80__struct_2_Abi *)&local_300,(compiler_rt_f80__struct_2_Abi *)(uint)bVar2,
           a_00);
  if ((bool)(bVar9 >> 2 & 1)) {
    pcVar8 = (compiler_rt_f80__struct_2_Abi *)(in__r6 * -2 + 1);
    __floatsixf((compiler_rt_f80__struct_2_Abi *)local_3e0,(i32)pcVar8);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_3f0,pcVar8,local_300);
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_400,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_2f3,local_300);
    __divxf3(&local_410,(compiler_rt_f80__struct_2_Abi *)local_400._4_4_,local_3f0[0]);
    __subxf3(&local_420,(compiler_rt_f80__struct_2_Abi *)(uint)local_2e3,local_2f0[0]);
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_430,(compiler_rt_f80__struct_2_Abi *)(uint)bVar2
             ,a_00);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_440,local_430[0],
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    __subxf3(&local_450,(compiler_rt_f80__struct_2_Abi *)local_440._4_4_,local_3e0[0]);
    if (local_4e4 == 0) {
      local_58 = local_450.exponent;
      puVar7 = &local_60;
      local_60 = local_450.mantissa._0_4_;
      local_5c = local_450.mantissa._4_4_;
      local_56 = local_450._10_1_;
      local_55 = local_450._11_1_;
      local_54 = local_450._12_1_;
      local_53 = local_450._13_1_;
      local_52 = local_450._14_1_;
      local_51 = local_450._15_1_;
    }
    else {
      local_70 = local_450.mantissa._0_4_;
      local_6c = local_450.mantissa._4_4_;
      local_68 = local_450.exponent ^ 0x8000;
      puVar7 = &local_70;
    }
    uVar3 = puVar7[2];
    *(undefined4 *)((int)x_ + 0xc) = puVar7[3];
    uVar4 = puVar7[1];
    uVar5 = *puVar7;
    *(undefined4 *)((int)x_ + 8) = uVar3;
    *(undefined4 *)((int)x_ + 4) = uVar4;
    *(undefined4 *)x_ = uVar5;
  }
  else if (in__r6 == 0) {
    *(compiler_rt_f80__struct_2_Abi **)x_ = local_300;
    *(undefined4 *)((int)x_ + 4) = local_2fc;
    *(u16 *)((int)x_ + 8) = local_2f8;
    *(undefined1 *)((int)x_ + 10) = local_2f6;
    *(undefined1 *)((int)x_ + 0xb) = local_2f5;
    *(undefined1 *)((int)x_ + 0xc) = local_2f4;
    *(byte *)((int)x_ + 0xd) = local_2f3;
    *(undefined1 *)((int)x_ + 0xe) = local_2f2;
    *(undefined1 *)((int)x_ + 0xf) = local_2f1;
  }
  else {
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_310,local_300,local_300);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_320,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_303,local_310[0]);
    __subxf3(&local_330,(compiler_rt_f80__struct_2_Abi *)(uint)local_311,local_320[0]);
    __subxf3(&local_340,(compiler_rt_f80__struct_2_Abi *)(uint)local_2e3,local_2f0[0]);
    __divxf3((compiler_rt_f80__struct_2_Abi *)local_350,local_300,
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_360,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_343,local_350[0]);
    __subxf3((compiler_rt_f80__struct_2_Abi *)local_370,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_353,local_360[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_380,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_363,local_370[0]);
    __addxf3((compiler_rt_f80__struct_2_Abi *)local_390,local_380[0],
             (compiler_rt_f80__struct_2_Abi *)0x80000000);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_3a0,local_380[0],local_370[0]);
    __addxf3(&local_3b0,(compiler_rt_f80__struct_2_Abi *)local_3a0._4_4_,local_390[0]);
    __mulxf3((compiler_rt_f80__struct_2_Abi *)local_3c0,
             (compiler_rt_f80__struct_2_Abi *)(uint)local_343,local_350[0]);
    __addxf3(&local_3d0,(compiler_rt_f80__struct_2_Abi *)local_3c0._4_4_,local_370[0]);
    *(undefined4 *)x_ = local_3d0.mantissa._0_4_;
    *(undefined4 *)((int)x_ + 4) = local_3d0.mantissa._4_4_;
    *(u16 *)((int)x_ + 8) = local_3d0.exponent;
    *(undefined4 *)((int)x_ + 10) = local_3d0._10_4_;
    *(undefined2 *)((int)x_ + 0xe) = local_3d0._14_2_;
  }
  return;
}

