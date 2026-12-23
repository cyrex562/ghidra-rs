
/* WARNING: Heritage AFTER dead removal. Example location: s1 : 0x00021b28 */
/* WARNING: Restarted to delay deadcode elimination for space: register */

uint main(uint param_1,int param_2)

{
  float fVar1;
  short sVar2;
  usize uVar3;
  c_char *pcVar4;
  usize uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  usize uVar14;
  int iVar15;
  char *pcVar16;
  int iVar17;
  int iVar18;
  int iVar19;
  uint uVar20;
  int iVar21;
  undefined4 uVar22;
  undefined4 uVar23;
  float extraout_r0;
  undefined4 extraout_r0_00;
  uint uVar24;
  undefined4 extraout_r1;
  int iVar25;
  uint uVar26;
  uint in_fpscr;
  float fVar27;
  undefined4 uVar28;
  double in_d0;
  double dVar29;
  float fVar30;
  undefined4 in_s3;
  double in_d2;
  undefined4 in_s7;
  undefined4 in_s9;
  double dVar31;
  double dVar32;
  double dVar33;
  double dVar34;
  double dVar35;
  double dVar36;
  double dVar37;
  double dVar38;
  double dVar39;
  double dVar40;
  double dVar41;
  double dVar42;
  double dVar43;
  double dVar44;
  double dVar45;
  double dVar46;
  i64 a;
  undefined8 uVar47;
  undefined4 local_160;
  float local_15c;
  undefined4 local_158;
  undefined4 local_154;
  c_char local_138 [24];
  int local_120 [3];
  int local_114;
  uint local_110 [4];
  undefined4 local_fe;
  undefined1 local_fa;
  undefined1 local_f9;
  char local_f8 [8];
  char acStack_f0 [8];
  char local_e8 [8];
  undefined8 uStack_e0;
  char acStack_d8 [8];
  uint local_d0;
  int local_cc;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  double dStack_78;
  
  uVar24 = g_depth;
  local_f9 = (undefined1)param_1;
  local_110[1] = 0;
  dVar31 = (double)VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  local_f8[0] = 'M';
  local_f8[1] = 'i';
  local_f8[2] = 'x';
  local_f8[3] = 'e';
  local_f8[4] = 'd';
  local_f8[5] = ' ';
  local_f8[6] = 'C';
  local_f8[7] = 'a';
  acStack_f0[0] = 's';
  acStack_f0[1] = 'e';
  acStack_f0[2] = ' ';
  acStack_f0[3] = 'W';
  acStack_f0[4] = 'o';
  acStack_f0[5] = 'r';
  acStack_f0[6] = 'd';
  acStack_f0[7] = 's';
  local_e8[0] = ' ';
  local_e8[1] = 'h';
  local_e8[2] = 'e';
  local_e8[3] = 'r';
  local_e8[4] = 'e';
  local_e8[5] = '\0';
  local_e8[6] = '\0';
  local_e8[7] = '\0';
  uStack_e0 = 0;
  local_fa = 5;
  uStack_80 = 0x4010000000000000;
  local_fe = 0x4030201;
  uStack_88 = 0x4008000000000000;
  uStack_90 = 0x4000000000000000;
  uStack_98 = 0x3ff0000000000000;
  local_110[3] = 1;
  local_110[2] = 1;
  local_110[0] = param_1;
  dStack_78 = dVar31;
  weighted(&uStack_98,5);
  pair_add(acStack_d8,(int)param_1 >> 0x1f,0,0x100);
  mixed_make(0x40400000,&local_160,param_1);
  fVar1 = local_15c;
  big_make(0,&local_160,param_1);
  uVar3 = strlen(local_138);
  pcVar4 = (c_char *)day_name(param_1);
  uVar5 = strlen(pcVar4);
  uVar6 = is_even(param_1 + 10);
  a = ackermann(2,param_1);
  uVar7 = gcd_tail(param_1 * 0x30,0x12,0);
  uVar47 = try_jump(param_1);
  dVar34 = (double)sum_doubles(4,(int)((ulonglong)uVar47 >> 0x20),0,0x3ff00000);
  uVar8 = format_into(acStack_d8,0x40,"%d:%s:%.2f",param_1);
  uVar26 = param_1 & 0xffff | 0x70000;
  uVar9 = apply_small(param_1,uVar26);
  apply_unary(0,twice);
  apply_unary(0,negate);
  grid_fill();
  matmul2(&DAT_000107c0,local_110,local_120);
  iVar25 = param_1 + 2;
  iVar10 = grid_trace(iVar25);
  iVar11 = counter_next(2);
  iVar12 = counter_next(3);
  iVar13 = crc16(&local_fe,6);
  pcVar4 = (c_char *)month_of(iVar25);
  uVar14 = strlen(pcVar4);
  iVar15 = word_count("Mixed Case Words here");
  reverse_in_place(local_f8);
  if ((int)param_1 < 2) {
    pcVar16 = "hello";
  }
  else {
    pcVar16 = *(char **)(param_2 + 4);
  }
  iVar17 = char_class(param_1 + 0x30);
  iVar18 = char_class(0x65);
  iVar19 = sparse_switch(param_1 * 100);
  iVar25 = dense_switch(iVar25,0xc,3);
  reg_unpack(0x1234abcd);
  uVar20 = reg_pack();
  big_total(local_160,local_15c,local_158,local_154);
  sVar2 = small_swap(uVar26);
  iVar21 = small_sum(uVar26);
  newton_sqrt(SUB84(dVar31 + dVar31,0));
  dVar29 = dVar31 * 0.1;
  fVar30 = (float)((ulonglong)dVar29 >> 0x20);
  float_bits_sum(SUB84(dVar29,0));
  fVar27 = SUB84(dVar31,0);
  uVar22 = float_cmp(fVar27,fVar30,0);
  VectorSignedToFloat(param_1,(byte)(in_fpscr >> 0x16) & 3);
  fclamp();
  vec2_dot(0x3fc00000,fVar30,0x40000000);
  vec2_add(0x3fc00000,fVar30,0x40000000);
  vec2_scale(0x3fc00000,fVar30,0x40000000);
  vec3d_len2(0,fVar30,0,in_s3,fVar27);
  vec3d_cross(0,fVar30,0,in_s3,fVar27,(int)((ulonglong)in_d2 >> 0x20),0,in_s7,0,in_s9,0);
  mix_conv(0x40200000,fVar30,0,param_1,4000000000,uVar24 + 0xd5fa0e00,
           ((int)uVar24 >> 0x1f) - ((uVar24 < 0x2a05f200) + 1));
  dVar33 = (double)CONCAT44(fVar30,fVar27) +
           (double)(fVar27 + fVar30 + fVar27) + 0.0 + (double)CONCAT44(fVar30,fVar27) + in_d2;
  uVar28 = SUB84(dVar33,0);
  dmax(uVar28,fVar30,0);
  uVar23 = round_trip(SUB84(dVar31 * 123.75,0));
  uVar24 = iVar21 + sVar2;
  dVar35 = (double)VectorSignedToFloat(uVar23,(byte)(in_fpscr >> 0x16) & 3);
  dVar38 = (double)VectorSignedToFloat(uVar22,(byte)(in_fpscr >> 0x16) & 3);
  __aeabi_l2f(CONCAT44(local_cc + ((int)uVar24 >> 0x1f) + (uint)CARRY4(local_d0,uVar24),
                       local_d0 + uVar24));
  dVar32 = (double)VectorUnsignedToFloat(uVar3,(byte)(in_fpscr >> 0x16) & 3);
  __aeabi_l2d(a);
  dVar36 = (double)VectorUnsignedToFloat(uVar6,(byte)(in_fpscr >> 0x16) & 3);
  dVar39 = (double)VectorSignedToFloat(uVar7,(byte)(in_fpscr >> 0x16) & 3);
  dVar43 = (double)VectorUnsignedToFloat(uVar20 & 0xffff,(byte)(in_fpscr >> 0x16) & 3);
  dVar40 = (double)VectorSignedToFloat((int)uVar47,(byte)(in_fpscr >> 0x16) & 3);
  dVar44 = (double)VectorSignedToFloat(iVar17 + uVar5 + iVar18 + iVar19 + iVar25,
                                       (byte)(in_fpscr >> 0x16) & 3);
  dVar45 = (double)VectorSignedToFloat(uVar9,(byte)(in_fpscr >> 0x16) & 3);
  dVar46 = (double)VectorSignedToFloat(uVar8,(byte)(in_fpscr >> 0x16) & 3);
  dVar41 = (double)VectorSignedToFloat(local_120[0] + iVar10 + local_114 + iVar11 + iVar12,
                                       (byte)(in_fpscr >> 0x16) & 3);
  dVar42 = (double)VectorUnsignedToFloat(uVar14 + iVar13 + iVar15,(byte)(in_fpscr >> 0x16) & 3);
  iVar10 = compare_ci("Hello",pcVar16);
  iVar11 = find_sub(local_f8,&DAT_00010761);
  dVar37 = (double)VectorSignedToFloat(iVar11 + iVar10,(byte)(in_fpscr >> 0x16) & 3);
  dVar37 = in_d0 + dVar45 + in_d0 +
           dVar34 + dVar46 +
           dVar36 + (double)CONCAT44(extraout_r1,extraout_r0_00) + dVar39 + dVar40 +
           in_d0 + dVar32 +
           dVar31 + dVar31 + dVar29 + dVar38 +
           dVar33 + (double)CONCAT44(fVar30,uVar28) + in_d0 + dVar35 + (double)fVar27 +
           (double)(fVar1 + extraout_r0) + dVar43 + dVar44 + dVar41 + dVar42 + dVar37;
  printf("%s %s %.3f\n",acStack_d8,local_f8,dVar37);
  return (uint)(longlong)dVar37 & 0xff;
}

