
void cosq(f128 x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 b_02;
  compiler_rt_f128__struct_0_Abi__struct_1 b_03;
  compiler_rt_f128__struct_0_Abi__struct_1 b_04;
  compiler_rt_f128__struct_0_Abi__struct_1 b_05;
  compiler_rt_f128__struct_0_Abi__struct_1 b_06;
  compiler_rt_f128__struct_0_Abi__struct_1 b_07;
  compiler_rt_f128__struct_0_Abi__struct_1 b_08;
  compiler_rt_f128__struct_0_Abi__struct_1 b_09;
  compiler_rt_f128__struct_0_Abi__struct_1 b_10;
  compiler_rt_f128__struct_0_Abi__struct_1 b_11;
  compiler_rt_f128__struct_0_Abi__struct_1 b_12;
  compiler_rt_f128__struct_0_Abi__struct_1 b_13;
  undefined4 *in_r0;
  u64 *in_r1;
  undefined4 extraout_r1;
  undefined4 in_r2;
  undefined4 in_r3;
  undefined1 in_q1 [16];
  uint uVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 a_01;
  compiler_rt_f128__struct_0_Abi__struct_1 a_02;
  compiler_rt_f128__struct_0_Abi__struct_1 a_03;
  compiler_rt_f128__struct_0_Abi__struct_1 a_04;
  compiler_rt_f128__struct_0_Abi__struct_1 a_05;
  compiler_rt_f128__struct_0_Abi__struct_1 a_06;
  compiler_rt_f128__struct_0_Abi__struct_1 a_07;
  compiler_rt_f128__struct_0_Abi__struct_1 a_08;
  compiler_rt_f128__struct_0_Abi__struct_1 a_09;
  compiler_rt_f128__struct_0_Abi__struct_1 a_10;
  compiler_rt_f128__struct_0_Abi__struct_1 a_11;
  compiler_rt_f128__struct_0_Abi__struct_1 a_12;
  undefined4 local_190;
  undefined4 uStack_18c;
  undefined4 uStack_188;
  undefined4 uStack_184;
  undefined8 local_180;
  undefined8 uStack_178;
  undefined8 local_170;
  undefined8 uStack_168;
  undefined8 local_160;
  undefined8 uStack_158;
  undefined8 local_150;
  undefined8 uStack_148;
  undefined8 local_140;
  undefined8 uStack_138;
  undefined8 local_130;
  undefined8 uStack_128;
  undefined8 local_120;
  undefined8 uStack_118;
  undefined8 local_110;
  undefined8 uStack_108;
  undefined8 local_100;
  undefined8 uStack_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined4 local_e0;
  undefined4 local_dc;
  undefined1 local_d0 [8];
  undefined4 uStack_c8;
  uint uStack_c4;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined1 local_b0 [8];
  undefined4 uStack_a8;
  undefined4 uStack_a4;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined4 local_80;
  undefined4 uStack_7c;
  undefined4 uStack_78;
  undefined4 uStack_74;
  
                    /* Unresolved local var: f64 C8@[???]
                       Unresolved local var: f64 C9@[???]
                       Unresolved local var: f64 C10@[???]
                       Unresolved local var: f64 C11@[???]
                       Unresolved local var: f128 z@[???]
                       Unresolved local var: f128 r@[???] */
  a.lo._0_4_ = &local_190;
  b.hi._0_4_ = (int)*in_r1;
  b.lo = in_r1[1];
  b.hi._4_4_ = *(undefined4 *)((int)in_r1 + 4);
  a.lo._4_4_ = in_r1;
  a.hi = *in_r1;
  __multf3(a,b);
  a_10.hi._4_4_ = uStack_18c;
  a_10.hi._0_4_ = local_190;
  a_09.hi._4_4_ = uStack_18c;
  a_09.hi._0_4_ = local_190;
  a_08.hi._4_4_ = uStack_18c;
  a_08.hi._0_4_ = local_190;
  a_07.hi._4_4_ = uStack_18c;
  a_07.hi._0_4_ = local_190;
  a_06.hi._4_4_ = uStack_18c;
  a_06.hi._0_4_ = local_190;
  a_05.hi._4_4_ = uStack_18c;
  a_05.hi._0_4_ = local_190;
  a_04.hi._4_4_ = uStack_18c;
  a_04.hi._0_4_ = local_190;
  a_03.hi._4_4_ = uStack_18c;
  a_03.hi._0_4_ = local_190;
  a_02.hi._4_4_ = uStack_18c;
  a_02.hi._0_4_ = local_190;
  a_01.hi._4_4_ = uStack_18c;
  a_01.hi._0_4_ = local_190;
  a_00.hi._4_4_ = uStack_18c;
  a_00.hi._0_4_ = local_190;
  b_00.lo._4_4_ = uStack_184;
  b_00.lo._0_4_ = uStack_188;
  b_00.hi._0_4_ = 0;
  b_00.hi._4_4_ = 0x90000000;
  a_00.lo._4_4_ = 0x27d765b0;
  a_00.lo._0_4_ = &local_180;
  __multf3(a_00,b_00);
  local_90 = local_180;
  uStack_88 = uStack_178;
  local_a0 = 0;
  uStack_98 = 0xbfb90ce20cd868a2;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_01.lo._4_4_ = uStack_184;
  b_01.lo._0_4_ = uStack_188;
  b_01.hi._0_4_ = local_80;
  b_01.hi._4_4_ = uStack_7c;
  a_01.lo._4_4_ = uStack_7c;
  a_01.lo._0_4_ = &local_170;
  __multf3(a_01,b_01);
  local_90 = local_170;
  uStack_88 = uStack_168;
  local_a0 = 0x7000000000000000;
  uStack_98 = 0x3fc1e542b8a108c0;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_02.lo._4_4_ = uStack_184;
  b_02.lo._0_4_ = uStack_188;
  b_02.hi._0_4_ = local_80;
  b_02.hi._4_4_ = uStack_7c;
  a_02.lo._4_4_ = uStack_7c;
  a_02.lo._0_4_ = &local_160;
  __multf3(a_02,b_02);
  local_90 = local_160;
  uStack_88 = uStack_158;
  local_a0 = 0xc000000000000000;
  uStack_98 = 0xbfca6827863b100e;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_03.lo._4_4_ = uStack_184;
  b_03.lo._0_4_ = uStack_188;
  b_03.hi._0_4_ = local_80;
  b_03.hi._4_4_ = uStack_7c;
  a_03.lo._4_4_ = uStack_7c;
  a_03.lo._0_4_ = &local_150;
  __multf3(a_03,b_03);
  local_90 = local_150;
  uStack_88 = uStack_148;
  local_a0 = 0xdda73725a8cb76c2;
  uStack_98 = 0x3fd2ae7f3e733b48;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_04.lo._4_4_ = uStack_184;
  b_04.lo._0_4_ = uStack_188;
  b_04.hi._0_4_ = local_80;
  b_04.hi._4_4_ = uStack_7c;
  a_04.lo._4_4_ = uStack_7c;
  a_04.lo._0_4_ = &local_140;
  __multf3(a_04,b_04);
  local_90 = local_140;
  uStack_88 = uStack_138;
  local_a0 = 0xc2a38fc44bbc8df5;
  uStack_98 = 0xbfda93974a8c07c9;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_05.lo._4_4_ = uStack_184;
  b_05.lo._0_4_ = uStack_188;
  b_05.hi._0_4_ = local_80;
  b_05.hi._4_4_ = uStack_7c;
  a_05.lo._4_4_ = uStack_7c;
  a_05.lo._0_4_ = &local_130;
  __multf3(a_05,b_05);
  local_90 = local_130;
  uStack_88 = uStack_128;
  local_a0 = 0x7b51b5f62ea9599a;
  uStack_98 = 0x3fe21eed8eff8d89;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_06.lo._4_4_ = uStack_184;
  b_06.lo._0_4_ = uStack_188;
  b_06.hi._0_4_ = local_80;
  b_06.hi._4_4_ = uStack_7c;
  a_06.lo._4_4_ = uStack_7c;
  a_06.lo._0_4_ = &local_120;
  __multf3(a_06,b_06);
  local_90 = local_120;
  uStack_88 = uStack_118;
  local_a0 = 0xc72eef94869cac2a;
  uStack_98 = 0xbfe927e4fb7789f5;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_07.lo._4_4_ = uStack_184;
  b_07.lo._0_4_ = uStack_188;
  b_07.hi._0_4_ = local_80;
  b_07.hi._4_4_ = uStack_7c;
  a_07.lo._4_4_ = uStack_7c;
  a_07.lo._0_4_ = &local_110;
  __multf3(a_07,b_07);
  local_90 = local_110;
  uStack_88 = uStack_108;
  local_a0 = 0xa01a019fffc4b13d;
  uStack_98 = 0x3fefa01a01a01a01;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_08.lo._4_4_ = uStack_184;
  b_08.lo._0_4_ = uStack_188;
  b_08.hi._0_4_ = local_80;
  b_08.hi._4_4_ = uStack_7c;
  a_08.lo._4_4_ = uStack_7c;
  a_08.lo._0_4_ = &local_100;
  __multf3(a_08,b_08);
  local_90 = local_100;
  uStack_88 = uStack_f8;
  local_a0 = 0x6c16c16c16bf5c98;
  uStack_98 = 0xbff56c16c16c16c1;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b_09.lo._4_4_ = uStack_184;
  b_09.lo._0_4_ = uStack_188;
  b_09.hi._0_4_ = local_80;
  b_09.hi._4_4_ = uStack_7c;
  a_09.lo._4_4_ = uStack_7c;
  a_09.lo._0_4_ = &local_f0;
  __multf3(a_09,b_09);
  local_90 = local_f0;
  uStack_88 = uStack_e8;
  local_a0 = 0x5555555555555548;
  uStack_98 = 0x3ffa555555555555;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_10.lo._0_4_ = &local_e0;
  b_10.lo._4_4_ = uStack_184;
  b_10.lo._0_4_ = uStack_188;
  b_10.hi._0_4_ = local_80;
  b_10.hi._4_4_ = uStack_7c;
  a_10.lo._4_4_ = uStack_7c;
  __multf3(a_10,b_10);
  b_11.hi._0_4_ = local_190;
  b_11.lo = 0x3ffe000000000000;
  b_11.hi._4_4_ = uStack_18c;
  __multf3((compiler_rt_f128__struct_0_Abi__struct_1)ZEXT416(local_d0),b_11);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  uVar1 = uStack_c4 ^ 0x80000000;
  local_a0 = 0;
  uStack_98 = 0x3fff000000000000;
  uStack_88 = CONCAT44(uStack_c4,uStack_c8) ^ 0x8000000000000000;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_a0 = 0;
  uStack_98 = 0x3fff000000000000;
  uStack_88 = CONCAT44(uStack_74,uStack_78) ^ 0x8000000000000000;
  add_f128(x,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  uStack_88 = CONCAT44(uVar1,uStack_c8);
  add_f128(x,(f128)in_q1);
  b_12.lo._4_4_ = uStack_184;
  b_12.lo._0_4_ = uStack_188;
  b_12.hi._0_4_ = local_e0;
  b_12.hi._4_4_ = local_dc;
  a_11.lo._4_4_ = extraout_r1;
  a_11.lo._0_4_ = &local_c0;
  a_11.hi._4_4_ = uStack_18c;
  a_11.hi._0_4_ = local_190;
  __multf3(a_11,b_12);
  b_13.hi._0_4_ = in_r2;
  b_13.lo = in_r1[1];
  b_13.hi._4_4_ = in_r3;
  a_12.lo._4_4_ = in_r3;
  a_12.lo._0_4_ = local_b0;
  a_12.hi = *in_r1;
  __multf3(a_12,b_13);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_a0 = local_c0;
  uStack_98 = uStack_b8;
  uStack_88 = CONCAT44(uStack_a4,uStack_a8) ^ 0x8000000000000000;
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  add_f128(x,(f128)in_q1);
  *in_r0 = local_80;
  in_r0[1] = uStack_7c;
  in_r0[2] = uStack_78;
  in_r0[3] = uStack_74;
  return;
}

