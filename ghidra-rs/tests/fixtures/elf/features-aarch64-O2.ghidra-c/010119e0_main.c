
uint main(uint param_1,long param_2)

{
  uint uVar1;
  ushort uVar2;
  short sVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  undefined4 uVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  size_t sVar24;
  char *pcVar25;
  size_t sVar26;
  long lVar27;
  size_t sVar28;
  float extraout_var;
  long extraout_x1;
  long lVar29;
  float fVar30;
  float fVar31;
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
  float fVar42;
  double dVar43;
  float fVar44;
  undefined1 auStack_1a8 [40];
  char acStack_180 [24];
  int local_168 [3];
  int local_15c;
  uint local_158 [5];
  undefined1 local_144;
  undefined1 local_143;
  char local_140 [96];
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 uStack_d0;
  undefined8 uStack_c8;
  double local_c0;
  
  dVar43 = (double)(int)param_1;
  uStack_d8 = 0x4000000000000000;
  local_e0 = 0x3ff0000000000000;
  uStack_c8 = 0x4010000000000000;
  uStack_d0 = 0x4008000000000000;
  local_143 = (undefined1)param_1;
  builtin_strncpy(local_140,"Mixed Case Words here",0x16);
  local_140[0x18] = '\0';
  local_140[0x19] = '\0';
  local_140[0x1a] = '\0';
  local_140[0x1b] = '\0';
  local_140[0x1c] = '\0';
  local_140[0x1d] = '\0';
  local_140[0x1e] = '\0';
  local_140[0x1f] = '\0';
  local_140[0x16] = '\0';
  local_140[0x17] = '\0';
  local_144 = 5;
  local_158[4] = 0x4030201;
  lVar29 = (long)g_depth;
  local_158[3] = 1;
  local_158[1] = 0;
  local_158[2] = 1;
  local_158[0] = param_1;
  local_c0 = dVar43;
  dVar32 = (double)weighted(&local_e0,5);
  uVar1 = param_1 & 0xffff | 0x70000;
  big_make(auStack_1a8,0x3ff8000000000000,param_1);
  dVar33 = (double)big_total(auStack_1a8);
  sVar24 = strlen(acStack_180);
  pcVar25 = (char *)day_name(param_1);
  sVar26 = strlen(pcVar25);
  uVar4 = is_even(param_1 + 10);
  lVar27 = ackermann(2,param_1);
  iVar5 = gcd_tail(param_1 * 0x30,0x12,0);
  iVar6 = try_jump(param_1);
  dVar34 = (double)sum_doubles(0x3ff0000000000000,0x4004000000000000,0x4008000000000000,dVar43,4);
  iVar7 = format_into(0x3ff8000000000000,local_140 + 0x20,0x40,"%d:%s:%.2f",param_1,&DAT_010006e4);
  iVar8 = apply_small(param_1,uVar1);
  dVar35 = (double)apply_unary(0x3ff8000000000000,twice);
  dVar36 = (double)apply_unary(0x4000000000000000,negate);
  grid_fill();
  matmul2(&DAT_010006d0,local_158,local_168);
  iVar9 = grid_trace(param_1 + 2);
  iVar10 = counter_next(2);
  iVar11 = counter_next(3);
  iVar12 = crc16(local_158 + 4,6);
  pcVar25 = (char *)month_of(param_1 + 2);
  sVar28 = strlen(pcVar25);
  iVar13 = word_count("Mixed Case Words here");
  reverse_in_place(local_140);
  if ((int)param_1 < 2) {
    pcVar25 = "hello";
  }
  else {
    pcVar25 = *(char **)(param_2 + 8);
  }
  iVar14 = char_class(param_1 + 0x30);
  iVar15 = char_class(0x65);
  iVar16 = sparse_switch(param_1 * 100);
  iVar17 = dense_switch(param_1 + 2,0xc,3);
  uVar18 = reg_unpack(0x1234abcd);
  uVar2 = reg_pack(uVar18);
  mixed_make(0x40400000,param_1);
  pair_add(0x10000000000,0xfffffffffffffffb,(long)(int)param_1,9);
  sVar3 = small_swap(uVar1);
  iVar19 = small_sum(uVar1);
  dVar37 = (double)newton_sqrt(dVar43 + dVar43);
  dVar38 = (double)float_bits_sum(dVar43 * 0.1);
  iVar20 = float_cmp(dVar43,0x3ff0000000000000);
  fVar44 = (float)(int)param_1;
  fVar30 = (float)fclamp(fVar44,0,0x3f800000);
  fVar31 = (float)vec2_dot(0x3fc00000,fVar44,0x40000000,0x3f000000);
  fVar42 = fVar44;
  vec2_add(0x3fc00000,fVar44,0x40000000,0x3f000000);
  fVar44 = (float)vec2_scale(0x3fc00000,fVar44,0x40000000);
  dVar39 = (double)vec3d_len2(0x3ff0000000000000,0x4000000000000000,dVar43);
  dVar41 = dVar43;
  vec3d_cross(0x3ff0000000000000,0x4000000000000000,dVar43,0x3fe0000000000000,0xbff0000000000000,
              0x4010000000000000);
  dVar40 = (double)mix_conv(0x40200000,0x400a000000000000,param_1,4000000000,lVar29 + -5000000000);
  dVar40 = dVar40 + (double)(fVar31 + fVar42 + fVar44) + 0.0 + dVar39 + dVar41;
  dVar41 = (double)dmax(dVar40,0x4000000000000000);
  iVar21 = round_trip(dVar43 * 123.75);
  iVar22 = compare_ci("Hello",pcVar25);
  iVar23 = find_sub(local_140,&DAT_01000731);
  dVar32 = dVar35 + (double)iVar8 + dVar36 +
           dVar34 + (double)iVar7 +
           (double)uVar4 + (double)lVar27 + (double)iVar5 + (double)iVar6 +
           dVar33 + (double)sVar24 +
           dVar37 + dVar38 + (double)iVar20 +
           dVar40 + dVar41 + dVar32 + (double)iVar21 + (double)fVar30 +
           (double)(extraout_var + (float)(extraout_x1 + (iVar19 + sVar3))) + (double)uVar2 +
           (double)(iVar14 + (int)sVar26 + iVar15 + iVar17 + iVar16) +
           (double)(local_168[0] + iVar9 + local_15c + iVar10 + iVar11) +
           (double)(uint)(iVar12 + iVar13 + (int)sVar28) + (double)(iVar23 + iVar22);
  printf("%s %s %.3f\n",local_140 + 0x20,local_140,dVar32);
  return (int)dVar32 & 0xff;
}

