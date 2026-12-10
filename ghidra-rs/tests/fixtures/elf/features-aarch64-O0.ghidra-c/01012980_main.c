
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(int param_1,long param_2)

{
  short sVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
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
  int iVar18;
  int iVar19;
  int iVar20;
  int iVar21;
  int iVar22;
  float extraout_var;
  size_t sVar23;
  char *pcVar24;
  size_t sVar25;
  long lVar26;
  size_t sVar27;
  long extraout_x1;
  float fVar28;
  float fVar29;
  float fVar30;
  double dVar31;
  double dVar32;
  double dVar33;
  double dVar34;
  double dVar35;
  double dVar36;
  double dVar37;
  double dVar38;
  double dVar39;
  char *local_380;
  undefined4 uStack_1d4;
  undefined4 uStack_1cc;
  undefined4 uStack_1bc;
  undefined4 uStack_1b4;
  undefined4 local_194;
  undefined1 auStack_170 [64];
  undefined1 auStack_130 [40];
  char acStack_108 [24];
  int local_f0 [3];
  int local_e4;
  int local_e0 [4];
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined1 local_b6;
  undefined1 local_b5;
  undefined1 local_b4;
  undefined1 local_b3;
  undefined1 local_b2;
  undefined1 local_b1;
  char local_b0 [96];
  undefined8 local_50;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 local_38;
  double local_30;
  long local_28;
  
  local_28 = ___stack_chk_guard;
  fVar28 = (float)param_1;
  dVar39 = (double)param_1;
  local_50 = 0x3ff0000000000000;
  local_48 = 0x4000000000000000;
  local_40 = 0x4008000000000000;
  local_38 = 0x4010000000000000;
  local_30 = (double)param_1;
  local_194 = CONCAT22(7,(short)param_1);
  builtin_strncpy(local_b0,"Mixed Case Words here",0x16);
  local_b0[0x18] = '\0';
  local_b0[0x19] = '\0';
  local_b0[0x1a] = '\0';
  local_b0[0x1b] = '\0';
  local_b0[0x1c] = '\0';
  local_b0[0x1d] = '\0';
  local_b0[0x1e] = '\0';
  local_b0[0x1f] = '\0';
  local_b0[0x16] = '\0';
  local_b0[0x17] = '\0';
  local_b6 = 1;
  local_b5 = 2;
  local_b4 = 3;
  local_b3 = 4;
  local_b2 = 5;
  local_b1 = (undefined1)param_1;
  uStack_c8 = 0x400000003;
  local_d0 = 0x200000001;
  local_e0[1] = 0;
  local_e0[2] = 1;
  local_e0[3] = 1;
  local_e0[0] = param_1;
  fVar29 = (float)vec2_dot(0x3fc00000,fVar28,0x40000000,0x3f000000);
  fVar30 = fVar28;
  vec2_add(0x3fc00000,fVar28,0x40000000,0x3f000000);
  fVar28 = (float)vec2_scale(0x3fc00000,fVar28,0x40000000);
  dVar31 = (double)vec3d_len2(0x3ff0000000000000,0x4000000000000000,dVar39);
  vec3d_cross(0x3ff0000000000000,0x4000000000000000,dVar39,0x3fe0000000000000,0xbff0000000000000,
              0x4010000000000000);
  dVar32 = (double)mix_conv(0x40200000,0x400a000000000000,param_1,4000000000,
                            (long)g_depth + -5000000000);
  dVar32 = (double)(fVar29 + fVar30 + fVar28) + 0.0 + dVar31 + dVar39 + dVar32;
  iVar3 = round_trip((double)param_1 * 123.75);
  dVar31 = (double)weighted(&local_50,5);
  dVar39 = (double)dmax(dVar32,0x4000000000000000);
  fVar30 = (float)fclamp((float)param_1,0,0x3f800000);
  iVar4 = float_cmp((double)param_1,0x3ff0000000000000);
  dVar33 = (double)float_bits_sum((double)param_1 * 0.1);
  dVar34 = (double)newton_sqrt((double)param_1 * 2.0);
  iVar5 = small_sum(CONCAT44(uStack_1b4,local_194));
  sVar1 = small_swap(CONCAT44(uStack_1bc,local_194));
  pair_add(0x10000000000,0xfffffffffffffffb,(long)param_1,9);
  mixed_make(0x40400000,param_1);
  big_make(param_1);
  memcpy(auStack_170,auStack_130,0x40);
  dVar35 = (double)big_total(auStack_170);
  sVar23 = strlen(acStack_108);
  uVar6 = reg_unpack(0x1234abcd);
  uVar2 = reg_pack(CONCAT44(uStack_1cc,uVar6));
  iVar7 = dense_switch(param_1 + 2,0xc);
  iVar8 = sparse_switch(param_1 * 100);
  iVar9 = char_class(0x65);
  iVar10 = char_class(param_1 + 0x30);
  pcVar24 = (char *)day_name(param_1);
  sVar25 = strlen(pcVar24);
  iVar11 = is_even(param_1 + 10);
  lVar26 = ackermann(2,param_1);
  iVar12 = gcd_tail(param_1 * 0x30,0x12,0);
  iVar13 = try_jump(param_1);
  dVar36 = (double)sum_doubles(0x3ff0000000000000,0x4004000000000000,0x4008000000000000,
                               (double)param_1,4);
  iVar14 = format_into(0x3ff8000000000000,local_b0 + 0x20,0x40,"%d:%s:%.2f",param_1,&DAT_01000805);
  iVar15 = apply_small(param_1,CONCAT44(uStack_1d4,local_194));
  dVar37 = (double)apply_unary(0x3ff8000000000000,twice);
  dVar38 = (double)apply_unary(0x4000000000000000,negate);
  grid_fill();
  matmul2(&local_d0,local_e0,local_f0);
  iVar16 = grid_trace(param_1 + 2);
  iVar17 = counter_next(2);
  iVar18 = counter_next(3);
  iVar19 = crc16(&local_b6,6);
  pcVar24 = (char *)month_of(param_1 + 2);
  sVar27 = strlen(pcVar24);
  iVar20 = word_count(local_b0);
  reverse_in_place(local_b0);
  if (param_1 < 2) {
    local_380 = "hello";
  }
  else {
    local_380 = *(char **)(param_2 + 8);
  }
  iVar21 = compare_ci("Hello",local_380);
  iVar22 = find_sub(local_b0,&DAT_01000813);
  dVar31 = dVar32 + (double)iVar3 + dVar31 + dVar39 + (double)fVar30 +
           (double)iVar4 + dVar33 + dVar34 +
           (double)((float)(extraout_x1 + (iVar5 + sVar1)) + extraout_var) + dVar35 + (double)sVar23
           + (double)uVar2 + (double)(iVar7 + iVar8 + iVar9 + iVar10 + (int)sVar25) +
           (double)iVar11 + (double)lVar26 + (double)iVar12 + (double)iVar13 +
           dVar36 + (double)iVar14 + (double)iVar15 + dVar37 + dVar38 +
           (double)(iVar16 + local_f0[0] + local_e4 + iVar17 + iVar18) +
           (double)(uint)(iVar19 + (int)sVar27 + iVar20) + (double)(iVar21 + iVar22);
  iVar3 = printf("%s %s %.3f\n",local_b0 + 0x20,local_b0,dVar31);
  if (___stack_chk_guard - local_28 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_28,iVar3);
  }
  return (int)dVar31 & 0xff;
}

