
/* WARNING: Removing unreachable block (ram,0x00402dfa) */
/* WARNING: Removing unreachable block (ram,0x0040315c) */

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
  long extraout_RDX;
  long in_FS_OFFSET;
  float fVar28;
  float fVar29;
  float extraout_XMM0_Db;
  double dVar30;
  double dVar31;
  double dVar32;
  double dVar33;
  double dVar34;
  double dVar35;
  double dVar36;
  double dVar37;
  double dVar38;
  undefined4 local_1d4;
  undefined1 local_158 [16];
  double local_148;
  undefined4 local_138;
  undefined4 local_134;
  undefined4 local_130;
  undefined4 local_12c;
  int local_128 [7];
  int local_10c;
  undefined8 local_108;
  undefined8 local_100;
  undefined8 local_f8;
  undefined8 local_f0;
  double local_e8;
  undefined1 local_d8 [40];
  char local_b0 [34];
  undefined1 local_8e;
  undefined1 local_8d;
  undefined1 local_8c;
  undefined1 local_8b;
  undefined1 local_8a;
  undefined1 local_89;
  char local_88 [104];
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  fVar28 = (float)param_1;
  local_108 = 0x3ff0000000000000;
  local_100 = 0x4000000000000000;
  local_f8 = 0x4008000000000000;
  local_f0 = 0x4010000000000000;
  local_e8 = (double)param_1;
  local_1d4 = CONCAT22(7,(short)param_1);
  builtin_strncpy(local_88,"Mixed Case Words here",0x16);
  local_88[0x16] = '\0';
  local_88[0x17] = '\0';
  local_88[0x18] = '\0';
  local_88[0x19] = '\0';
  local_88[0x1a] = '\0';
  local_88[0x1b] = '\0';
  local_88[0x1c] = '\0';
  local_88[0x1d] = '\0';
  local_88[0x1e] = '\0';
  local_88[0x1f] = '\0';
  local_8e = 1;
  local_8d = 2;
  local_8c = 3;
  local_8b = 4;
  local_8a = 5;
  local_89 = (undefined1)param_1;
  local_138 = 1;
  local_134 = 2;
  local_130 = 3;
  local_12c = 4;
  local_128[1] = 0;
  local_128[2] = 1;
  local_128[3] = 1;
  local_128[0] = param_1;
  fVar29 = (float)vec2_dot(CONCAT44(fVar28,0x3fc00000),0x3f00000040000000);
  vec2_add(CONCAT44(fVar28,0x3fc00000),0x3f00000040000000);
  fVar28 = (float)vec2_scale(CONCAT44(fVar28,0x3fc00000));
  dVar30 = (double)vec3d_len2();
  vec3d_cross(local_158);
  dVar31 = (double)mix_conv(0x40200000,0x400a000000000000,param_1,4000000000,
                            (long)g_depth + -5000000000);
  dVar31 = dVar31 + local_148 + dVar30 + (double)(fVar28 + extraout_XMM0_Db + fVar29) + 0.0;
  iVar3 = round_trip((double)param_1 * 123.75);
  dVar30 = (double)weighted(&local_108,5);
  dVar32 = (double)dmax(dVar31,0x4000000000000000);
  fVar28 = (float)fclamp((float)param_1,0);
  iVar4 = float_cmp((double)param_1,0x3ff0000000000000);
  dVar33 = (double)float_bits_sum((double)param_1 * 0.1);
  dVar34 = (double)newton_sqrt((double)param_1 + (double)param_1);
  iVar5 = small_sum(local_1d4);
  sVar1 = small_swap(local_1d4);
  pair_add(0x10000000000,0xfffffffffffffffb,(long)param_1,9);
  mixed_make(0x40400000,param_1);
  big_make(0x3ff8000000000000,local_d8,param_1);
  dVar35 = (double)big_total();
  sVar23 = strlen(local_b0);
  uVar6 = reg_unpack(0x1234abcd);
  uVar2 = reg_pack(uVar6);
  iVar7 = dense_switch(param_1 + 2,0xc,3);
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
  iVar14 = format_into(0x3ff8000000000000,local_88 + 0x20,0x40,"%d:%s:%.2f",param_1,&DAT_004040d8);
  iVar15 = apply_small(param_1,local_1d4);
  dVar37 = (double)apply_unary(0x3ff8000000000000,twice);
  dVar38 = (double)apply_unary(0x4000000000000000,negate);
  grid_fill();
  matmul2(&local_138,local_128,local_128 + 4);
  iVar16 = grid_trace(param_1 + 2);
  iVar17 = counter_next(2);
  iVar18 = counter_next(3);
  iVar19 = crc16(&local_8e,6);
  pcVar24 = (char *)month_of(param_1 + 2);
  sVar27 = strlen(pcVar24);
  iVar20 = word_count(local_88);
  reverse_in_place(local_88);
  if (param_1 < 2) {
    pcVar24 = "hello";
  }
  else {
    pcVar24 = *(char **)(param_2 + 8);
  }
  iVar21 = compare_ci("Hello",pcVar24);
  iVar22 = find_sub(local_88,&DAT_004040f1);
  dVar30 = (double)(iVar22 + iVar21) +
           (double)(uint)(iVar20 + iVar19 + (int)sVar27) +
           (double)(iVar18 + local_128[4] + iVar16 + local_10c + iVar17) +
           dVar38 + dVar37 + (double)iVar15 +
           (double)iVar14 + dVar36 +
           (double)iVar13 + (double)iVar12 + (double)lVar26 + (double)iVar11 +
           (double)((int)sVar25 + iVar7 + iVar8 + iVar9 + iVar10) +
           (double)uVar2 +
           (double)sVar23 + dVar35 +
           (double)(extraout_var + (float)(extraout_RDX + (sVar1 + iVar5))) +
           dVar34 + dVar33 + (double)iVar4 +
           (double)fVar28 + dVar32 + dVar30 + (double)iVar3 + dVar31;
  printf("%s %s %.3f\n",local_88 + 0x20,local_88,dVar30);
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (int)dVar30 & 0xff;
}

