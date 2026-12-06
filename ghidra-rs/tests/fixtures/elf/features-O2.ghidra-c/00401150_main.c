
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

uint main(ulong param_1,long param_2)

{
  ushort uVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  ulong uVar11;
  undefined8 uVar12;
  float extraout_var;
  size_t sVar13;
  char *pcVar14;
  long lVar15;
  int extraout_EDX;
  undefined8 extraout_RDX;
  int iVar16;
  uint uVar17;
  undefined8 uVar18;
  uint uVar19;
  long in_FS_OFFSET;
  float extraout_XMM0_Da;
  float fVar20;
  float extraout_XMM0_Db;
  double dVar21;
  double dVar22;
  double extraout_XMM0_Qa;
  undefined8 extraout_XMM0_Qa_00;
  undefined8 extraout_XMM0_Qa_01;
  double extraout_XMM0_Qa_02;
  float extraout_XMM1_Da;
  double extraout_XMM1_Qa;
  double extraout_XMM1_Qa_00;
  double extraout_XMM1_Qa_01;
  double dVar23;
  float fVar24;
  double dVar25;
  double dVar26;
  undefined1 local_168 [16];
  double local_158;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined1 local_138 [16];
  int local_128;
  int local_11c;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  double local_f8;
  undefined1 local_e8 [40];
  char acStack_c0 [32];
  undefined4 local_a0;
  undefined1 local_9c;
  undefined1 local_9b;
  char local_98 [104];
  long local_30;
  
  uVar17 = (uint)param_1;
  dVar26 = (double)(int)uVar17;
  uVar18 = 9;
  uVar19 = uVar17 & 0xffff | 0x70000;
  iVar16 = uVar17 + 2;
  uVar11 = (ulong)(uint)(float)(int)uVar17 << 0x20 | 0x3fc00000;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_118 = 0x3ff0000000000000;
  uStack_110 = 0x4000000000000000;
  local_108 = 0x4008000000000000;
  uStack_100 = 0x4010000000000000;
  builtin_strncpy(local_98,"Mixed Case Words here",0x16);
  local_98[0x16] = '\0';
  local_98[0x17] = '\0';
  local_98[0x18] = '\0';
  local_98[0x19] = '\0';
  local_98[0x1a] = '\0';
  local_98[0x1b] = '\0';
  local_98[0x1c] = '\0';
  local_98[0x1d] = '\0';
  local_98[0x1e] = '\0';
  local_98[0x1f] = '\0';
  local_9b = (undefined1)param_1;
  local_a0 = 0x4030201;
  local_9c = 5;
  local_148 = 0x200000001;
  uStack_140 = 0x400000003;
  local_138._4_12_ = DAT_004031c0._4_12_;
  local_138._0_4_ = uVar17;
  local_f8 = dVar26;
  uVar12 = vec2_dot(uVar11,0x3f00000040000000,param_1,4000000000);
  fVar24 = extraout_XMM0_Da;
  vec2_add(uVar11,uVar12);
  fVar24 = fVar24 + extraout_XMM0_Db;
  fVar20 = (float)vec2_scale(uVar11);
  dVar25 = (double)(fVar24 + fVar20) + 0.0;
  dVar21 = (double)vec3d_len2();
  vec3d_cross(local_168);
  dVar21 = dVar21 + local_158;
  dVar22 = (double)mix_conv(param_1 & 0xffffffff);
  dVar22 = dVar25 + dVar21 + dVar22;
  iVar2 = round_trip(dVar26 * 123.75,&local_118,5);
  dVar25 = (double)iVar2;
  dVar21 = (double)weighted();
  dVar25 = dVar25 + dVar21;
  dVar21 = (double)dmax(dVar22,0x4000000000000000,uVar19,0xfffffffffffffffb,extraout_RDX,uVar18);
  dVar25 = dVar25 + dVar21;
  fVar24 = (float)fclamp();
  dVar21 = (double)fVar24;
  iVar2 = float_cmp(dVar26,0x3ff0000000000000);
  dVar23 = (double)iVar2;
  dVar22 = dVar21 + dVar25 + dVar22;
  dVar21 = (double)float_bits_sum(extraout_XMM0_Qa * 0.1);
  dVar23 = dVar23 + dVar21;
  uVar12 = newton_sqrt(dVar26 + dVar26);
  dVar21 = (double)small_sum(uVar12,0);
  dVar23 = dVar23 + dVar21;
  small_swap(uVar19);
  dVar23 = dVar23 + dVar22;
  pair_add(0x10000000000);
  mixed_make(param_1 & 0xffffffff,param_1 & 0xffffffff);
  big_make(0x3ff8000000000000,local_e8);
  dVar21 = (double)big_total();
  sVar13 = strlen(acStack_c0);
  uVar3 = reg_unpack(0,(double)(long)sVar13,0x1234abcd);
  uVar1 = reg_pack(extraout_XMM0_Qa_00,
                   extraout_XMM1_Qa + dVar21 + (double)(extraout_XMM1_Da + extraout_var) + dVar23,
                   uVar3,0xc,3);
  iVar2 = dense_switch(iVar16);
  iVar4 = sparse_switch(uVar17 * 100);
  iVar5 = char_class(0x65);
  iVar6 = char_class(uVar17 + 0x30);
  pcVar14 = (char *)day_name(param_1 & 0xffffffff);
  sVar13 = strlen(pcVar14);
  iVar7 = is_even(uVar17 + 10);
  lVar15 = ackermann(extraout_XMM0_Qa_01,(double)iVar7,2,param_1 & 0xffffffff);
  iVar7 = gcd_tail((double)lVar15 + extraout_XMM1_Qa_01,0,uVar17 * 0x30,0x12,0);
  iVar8 = try_jump(param_1 & 0xffffffff);
  dVar21 = (double)sum_doubles(0x3ff0000000000000,0x4004000000000000,0x4008000000000000,dVar26,4);
  iVar9 = format_into(0x3ff8000000000000,local_98 + 0x20,0x40,"%d:%s:%.2f",param_1 & 0xffffffff,
                      &DAT_0040304a);
  iVar10 = apply_small(param_1 & 0xffffffff,uVar19);
  dVar22 = (double)apply_unary(0x3ff8000000000000,twice);
  dVar25 = (double)apply_unary(0x4000000000000000,negate);
  dVar21 = dVar22 + (double)iVar10 + dVar25 +
           (double)iVar8 + (double)iVar7 + extraout_XMM0_Qa_02 +
           (double)uVar1 + extraout_XMM1_Qa_00 +
           (double)(iVar2 + iVar4 + iVar5 + iVar6 + (int)sVar13) + (double)iVar9 + dVar21;
  grid_fill(&local_148,local_138);
  matmul2(0);
  iVar2 = grid_trace(iVar16);
  counter_next(2,6,local_11c + iVar2 + local_128);
  iVar2 = counter_next(3);
  iVar4 = crc16(&local_a0);
  pcVar14 = (char *)month_of(iVar16);
  sVar13 = strlen(pcVar14);
  iVar5 = (int)sVar13;
  iVar6 = word_count(0,local_98);
  reverse_in_place(local_98);
  pcVar14 = "hello";
  if (1 < (int)uVar17) {
    pcVar14 = *(char **)(param_2 + 8);
  }
  iVar7 = compare_ci("Hello",pcVar14);
  iVar8 = find_sub(local_98,&DAT_0040305d);
  __printf_chk(2,"%s %s %.3f\n",local_98 + 0x20,local_98);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return (int)((double)(iVar7 + iVar8) +
              (double)(extraout_EDX + iVar2) + dVar21 + (double)(uint)(iVar6 + iVar5 + iVar4)) &
         0xff;
}

