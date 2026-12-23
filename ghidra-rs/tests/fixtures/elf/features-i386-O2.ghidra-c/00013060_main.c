
uint main(uint param_1,int param_2)

{
  char *pcVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  longdouble lVar6;
  undefined1 auVar7 [16];
  undefined8 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 local_2ac;
  undefined4 uStack_2a8;
  undefined4 uStack_2a4;
  undefined4 uStack_2a0;
  undefined4 local_29c;
  undefined4 uStack_298;
  undefined4 uStack_294;
  undefined4 uStack_290;
  double local_28c;
  char local_27c [4];
  float local_278;
  uint local_274;
  int local_270;
  double local_26c;
  double local_23c;
  undefined4 uStack_234;
  undefined4 uStack_230;
  float local_228;
  float fStack_224;
  undefined8 local_220;
  undefined8 local_218;
  undefined8 local_210;
  undefined8 local_208;
  char acStack_204 [12];
  undefined8 local_1f8;
  undefined4 local_1f0;
  double local_1ec;
  double local_1e4;
  double local_1dc;
  double local_1d4;
  double local_1cc;
  double local_1c4;
  longlong local_1bc;
  longlong local_1b4;
  double local_1ac;
  double local_1a4;
  double local_19c;
  double local_194;
  double local_18c;
  double local_184;
  double local_17c;
  double local_174;
  char local_16c [32];
  uint local_14c [4];
  int local_13c [3];
  int local_130;
  undefined4 local_12c;
  undefined4 uStack_128;
  undefined4 uStack_124;
  undefined4 uStack_120;
  double local_11c;
  longdouble local_10c;
  longdouble local_100;
  longdouble local_f4;
  longdouble local_e4;
  undefined4 local_d8;
  float local_d4;
  float local_d0;
  float local_cc;
  int local_c8;
  float local_c4;
  int local_c0;
  uint local_bc;
  int local_b8;
  float local_b4;
  size_t local_b0;
  uint local_ac;
  uint local_a8;
  size_t local_a4;
  int local_a0;
  undefined4 local_9c;
  int local_98;
  undefined4 local_94;
  int local_90;
  int local_8c;
  int local_88;
  int local_84;
  int local_80;
  int local_7c;
  int local_78;
  int local_74;
  size_t local_70;
  int local_6c;
  longdouble local_68;
  int local_5c;
  int local_58;
  double local_54;
  double local_4c;
  undefined8 uStack_44;
  undefined4 local_34;
  undefined1 local_30;
  undefined1 local_2f;
  longdouble local_2c;
  float local_1c;
  int local_18;
  undefined4 local_14;
  
  local_1c = (float)(int)param_1;
  iVar4 = (int)param_1 >> 0x1f;
  local_54 = (double)CONCAT44(local_54._4_4_,iVar4);
  local_2ac = 0;
  uStack_2a8 = 0x3ff00000;
  uStack_2a4 = 0;
  uStack_2a0 = 0x40000000;
  local_28c = (double)(int)param_1;
  local_29c = 0;
  uStack_298 = 0x40080000;
  uStack_294 = 0;
  uStack_290 = 0x40100000;
  local_14 = CONCAT22(7,(short)param_1);
  local_16c[0x1c] = '\0';
  local_16c[0x1d] = '\0';
  local_16c[0x1e] = '\0';
  local_16c[0x1f] = '\0';
  local_16c[0x18] = '\0';
  local_16c[0x19] = '\0';
  local_16c[0x1a] = '\0';
  local_16c[0x1b] = '\0';
  builtin_strncpy(local_16c + 0x10," here",6);
  local_16c[0x16] = '\0';
  local_16c[0x17] = '\0';
  builtin_strncpy(local_16c + 0xc,"ords",4);
  builtin_strncpy(local_16c + 8,"se W",4);
  builtin_strncpy(local_16c + 4,"d Ca",4);
  builtin_strncpy(local_16c,"Mixe",4);
  local_34 = 0x4030201;
  local_30 = 5;
  local_2f = (undefined1)param_1;
  local_14c[0] = param_1;
  local_14c[1] = 0;
  local_14c[2] = 1;
  local_14c[3] = 1;
  local_12c = local_2ac;
  uStack_128 = uStack_2a8;
  uStack_124 = uStack_2a4;
  uStack_120 = uStack_2a0;
  local_11c = local_28c;
  local_4c = local_28c;
  vec2_add(local_27c,0x3fc00000,local_1c,0x40000000,0x3f000000);
  local_c4 = local_278;
  vec2_scale(&local_228,0x3fc00000,local_1c,0x40000000);
  local_b4 = local_228;
  local_2c = (longdouble)
             vec3d_len2(local_12c,uStack_128,uStack_124,uStack_120,SUB84(local_11c,0),
                        (int)((ulonglong)local_11c >> 0x20));
  vec3d_cross(local_27c,local_12c,uStack_128,uStack_124,uStack_120,SUB84(local_11c,0),
              (int)((ulonglong)local_11c >> 0x20),0,0x3fe00000,0,0xbff00000,0,0x40100000);
  local_17c = local_26c;
  local_a8 = g_depth;
  local_68 = (longdouble)weighted(&local_2ac,5);
  local_c8 = small_sum(local_14);
  small_swap(local_13c,local_14);
  local_c0 = (int)(short)local_13c[0];
  uVar13 = 0;
  uVar12 = 9;
  uVar11 = 0xffffffff;
  uVar10 = 0xfffffffb;
  uVar9 = 0x100;
  uVar5 = param_1;
  pair_add();
  local_bc = local_274;
  local_b8 = local_270;
  mixed_make(&local_228,param_1,0x40400000,uVar9,uVar10,uVar11,uVar5,iVar4,uVar12,uVar13);
  local_cc = fStack_224;
  big_make(&local_228,param_1,0,0x3ff80000);
  local_f4 = (longdouble)
             big_total(local_228,fStack_224,local_220,(int)local_218,
                       (int)((ulonglong)local_218 >> 0x20),(int)local_210,
                       (int)((ulonglong)local_210 >> 0x20),(int)local_208,SUB84(local_208,4),
                       acStack_204._4_4_,acStack_204._8_4_,local_1f8,local_1f0);
  local_b0 = strlen((char *)((int)register0x00000010 + -0x204));
  reg_unpack(&local_d8,0x1234abcd);
  local_ac = reg_pack(local_d8);
  iVar4 = param_1 + 2;
  pcVar1 = (char *)day_name(param_1);
  local_a4 = strlen(pcVar1);
  local_90 = is_even(param_1 + 10);
  uVar8 = ackermann(2,param_1);
  local_9c = (undefined4)((ulonglong)uVar8 >> 0x20);
  local_94 = (undefined4)uVar8;
  local_98 = gcd_tail(param_1 * 0x30,0x12,0);
  local_a0 = try_jump(param_1);
  local_e4 = (longdouble)
             sum_doubles(4,0,0x3ff00000,0,0x40040000,0,0x40080000,SUB84(local_4c,0),
                         (int)((ulonglong)local_4c >> 0x20));
  local_8c = format_into(local_27c,0x40,"%d:%s:%.2f",param_1,&DAT_000106b4,0,0x3ff80000);
  local_88 = apply_small(param_1,local_14);
  local_10c = (longdouble)apply_unary(twice,0,0x3ff80000);
  local_100 = (longdouble)apply_unary(negate,0,0x40000000);
  grid_fill();
  matmul2(&DAT_00010480,local_14c,local_13c);
  local_80 = grid_trace(iVar4);
  local_84 = local_13c[0];
  local_5c = local_130;
  local_74 = counter_next(2);
  local_7c = counter_next(3);
  local_78 = crc16(&local_34,6);
  local_18 = iVar4;
  pcVar1 = (char *)month_of(iVar4);
  local_70 = strlen(pcVar1);
  local_6c = word_count("Mixed Case Words here");
  reverse_in_place(local_16c);
  local_1ec = (double)local_2c;
  local_1e4 = (double)local_68;
  local_1dc = (double)local_f4;
  uStack_234 = 0;
  uStack_230 = 0;
  local_1d4 = (double)local_e4;
  local_f4 = (longdouble)CONCAT28(local_f4._8_2_,local_1d4);
  local_1cc = (double)local_10c;
  local_1c4 = (double)local_100;
  local_e4 = (longdouble)CONCAT28(local_e4._8_2_,local_1c4);
  if (local_54._0_4_ < (int)(uint)(param_1 < 2)) {
    pcVar1 = "hello";
  }
  else {
    pcVar1 = *(char **)(param_2 + 4);
  }
  local_68 = (longdouble)CONCAT64(local_68._4_6_,pcVar1);
  local_174 = local_1e4;
  local_54 = local_1cc;
  local_2c._0_8_ = local_1ec;
  local_23c = local_1dc;
  iVar4 = char_class(param_1 + 0x30);
  uVar9 = char_class(0x65);
  local_10c = (longdouble)CONCAT64(local_10c._4_6_,uVar9);
  iVar2 = sparse_switch(param_1 * 100);
  local_18 = dense_switch(local_18,0xc,3);
  lVar6 = (longdouble)newton_sqrt(local_4c + local_4c);
  local_1a4 = (double)lVar6;
  lVar6 = (longdouble)float_bits_sum(local_4c * 0.1);
  local_19c = (double)lVar6;
  local_58 = float_cmp(SUB84(local_4c,0),(int)((ulonglong)local_4c >> 0x20),0,0x3ff00000);
  local_100 = (longdouble)fclamp(local_1c,0,0x3f800000);
  lVar6 = (longdouble)vec2_dot(0x3fc00000,local_1c,0x40000000,0x3f000000);
  local_d0 = (float)lVar6;
  local_2c._0_8_ = local_2c._0_8_ + local_17c + (double)(local_b4 + local_c4 + local_d0) + 0.0;
  lVar6 = (longdouble)
          mix_conv(param_1,4000000000,local_a8 + 0xd5fa0e00,
                   ((int)local_a8 >> 0x1f) + -2 + (uint)(0x2a05f1ff < local_a8),0x40200000,0,
                   0x400a0000);
  local_18c = (double)lVar6;
  local_2c._0_8_ = local_2c._0_8_ + local_18c;
  lVar6 = (longdouble)dmax(local_2c._0_8_,0,0x40000000);
  local_184 = (double)lVar6;
  iVar3 = round_trip(local_4c * 123.75);
  uVar5 = local_c8 + local_c0;
  local_194 = (double)local_100;
  local_1bc = CONCAT44(local_b8 + ((int)uVar5 >> 0x1f) + (uint)CARRY4(local_bc,uVar5),
                       local_bc + uVar5);
  local_d4 = (float)local_1bc;
  local_1b4 = CONCAT44(local_9c,local_94);
  local_1ac = (double)local_1b4;
  auVar7 = ZEXT416(local_70 + local_78 + local_6c) | ZEXT816(0x4330000000000000);
  uStack_44 = auVar7._8_8_;
  local_4c = (auVar7._0_8_ - 4503599627370496.0) +
             (double)(local_5c + local_74 + local_84 + local_80 + local_7c) +
             local_54 + (double)local_88 + local_e4._0_8_ +
             local_f4._0_8_ + (double)local_8c +
             (double)(int)(iVar2 + local_10c._0_4_ + iVar4 + local_a4 + local_18) +
             (double)(local_cc + local_d4) +
             (double)local_58 + local_19c + local_1a4 +
             local_174 + (double)iVar3 + local_184 + local_194 + local_2c._0_8_ +
             local_23c + ((double)((ulonglong)local_b0 | 0x4330000000000000) - 4503599627370496.0) +
             (double)(local_ac & 0xffff) +
             (double)local_a0 + local_1ac + (double)local_90 + (double)local_98;
  iVar4 = compare_ci("Hello",local_68._0_4_);
  iVar2 = find_sub(local_16c,&DAT_00010721);
  local_4c = (double)(iVar2 + iVar4) + local_4c;
  printf("%s %s %.3f\n",local_27c,local_16c,local_4c);
  return (int)local_4c & 0xff;
}

