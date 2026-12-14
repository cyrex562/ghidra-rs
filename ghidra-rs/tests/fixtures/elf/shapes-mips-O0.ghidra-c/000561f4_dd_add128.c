
void dd_add128(f128 a,f128 b)

{
  undefined1 b_00 [16];
  undefined1 b_01 [16];
  undefined1 b_02 [16];
  undefined1 b_03 [16];
  undefined1 b_04 [16];
  undefined1 b_05 [16];
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  uint uVar7;
  undefined4 *puVar8;
  undefined4 *puVar9;
  undefined4 *puVar10;
  uint uVar11;
  undefined1 a_00 [16];
  undefined1 a_01 [16];
  undefined1 a_02 [16];
  undefined1 a_03 [16];
  undefined1 a_04 [16];
  undefined1 a_05 [16];
  undefined4 in_stack_ffffff98;
  uint uVar12;
  undefined4 in_stack_ffffff9c;
  undefined4 uVar13;
  undefined4 in_stack_ffffffa0;
  undefined4 uVar14;
  undefined4 in_stack_ffffffa4;
  undefined4 uVar15;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  uint local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  uint local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  uint local_2c;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 ret@[???]
                       Unresolved local var: f128 s@[???] */
  puVar10 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar9 = SUB164((undefined1  [16])a >> 0x20,0);
  puVar8 = SUB164(a,0);
  local_58 = *puVar9;
  local_54 = puVar9[1];
  local_50 = puVar9[2];
  local_4c = puVar9[3];
  local_48 = *puVar10;
  local_40 = puVar10[2];
  local_3c = puVar10[3];
  a_00._12_4_ = puVar10[1];
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_00._0_4_ = &local_38;
  a_00._4_4_ = &local_58;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_00._8_4_ = &local_48;
  b_00._4_4_ = in_stack_ffffff9c;
  b_00._0_4_ = in_stack_ffffff98;
  b_00._8_4_ = in_stack_ffffffa0;
  b_00._12_4_ = in_stack_ffffffa4;
  local_44 = a_00._12_4_;
  add_f128((f128)a_00,(f128)b_00);
  uVar7 = local_2c;
  uVar5 = local_30;
  uVar3 = local_34;
  uVar1 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_48 = *puVar9;
  local_44 = puVar9[1];
  local_40 = puVar9[2];
  a_01._0_4_ = &local_38;
  a_01._4_4_ = &local_58;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_3c = puVar9[3] ^ 0x80000000;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_4c = local_2c;
  local_50 = local_30;
  local_54 = local_34;
  local_58 = local_38;
  b_01._4_4_ = local_30;
  b_01._0_4_ = local_2c;
  b_01._8_4_ = local_34;
  b_01._12_4_ = local_38;
  a_01._8_8_ = CONCAT44(puVar9[3],&local_48) ^ 0x8000000000000000;
  uVar12 = local_2c;
  uVar13 = local_30;
  uVar14 = local_34;
  uVar15 = local_38;
  add_f128((f128)a_01,(f128)b_01);
  uVar6 = local_30;
  uVar4 = local_34;
  uVar2 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_50 = uVar5;
  local_4c = uVar7;
  local_58 = uVar1;
  local_54 = uVar3;
  a_02._0_4_ = &local_38;
  a_02._4_4_ = &local_58;
  a_02._8_4_ = &local_48;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  uVar11 = local_2c ^ 0x80000000;
  local_40 = local_30;
  local_44 = local_34;
  local_48 = local_38;
  b_02._4_4_ = uVar13;
  b_02._0_4_ = uVar12;
  b_02._8_4_ = uVar14;
  b_02._12_4_ = uVar15;
  a_02._12_4_ = local_30;
  local_3c = uVar11;
  add_f128((f128)a_02,(f128)b_02);
  local_58 = *puVar9;
  local_54 = puVar9[1];
  local_50 = puVar9[2];
  local_4c = puVar9[3];
  a_03._0_4_ = &local_38;
  a_03._4_4_ = &local_58;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_3c = local_2c ^ 0x80000000;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_40 = local_30;
  local_44 = local_34;
  local_48 = local_38;
  b_03._4_4_ = uVar13;
  b_03._0_4_ = uVar12;
  b_03._8_4_ = uVar14;
  b_03._12_4_ = uVar15;
  a_03._8_8_ = CONCAT44(local_2c,&local_48) ^ 0x8000000000000000;
  add_f128((f128)a_03,(f128)b_03);
  uVar7 = local_2c;
  uVar5 = local_30;
  uVar3 = local_34;
  uVar1 = local_38;
  local_50 = puVar10[2];
  a_04._12_4_ = puVar10[3];
  local_54 = puVar10[1];
  a_04._0_4_ = &local_38;
  a_04._4_4_ = &local_58;
  a_04._8_4_ = &local_48;
  local_58 = *puVar10;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
  local_40 = uVar6;
  local_44 = uVar4;
  local_48 = uVar2;
  b_04._4_4_ = uVar13;
  b_04._0_4_ = uVar12;
  b_04._8_4_ = uVar14;
  b_04._12_4_ = uVar15;
  local_4c = a_04._12_4_;
  local_3c = uVar11;
  add_f128((f128)a_04,(f128)b_04);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_4c = uVar7;
  local_50 = uVar5;
  a_05._0_4_ = &local_38;
  a_05._4_4_ = &local_58;
  a_05._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_3c = local_2c;
  local_40 = local_30;
  local_48 = local_38;
  local_44 = local_34;
  local_54 = uVar3;
  local_58 = uVar1;
  b_05._4_4_ = uVar13;
  b_05._0_4_ = uVar12;
  b_05._8_4_ = uVar14;
  b_05._12_4_ = uVar15;
  a_05._12_4_ = local_2c;
  add_f128((f128)a_05,(f128)b_05);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  puVar8[7] = local_2c;
  puVar8[6] = local_30;
  puVar8[4] = local_38;
  puVar8[5] = local_34;
  puVar8[3] = uVar12;
  puVar8[2] = uVar13;
  puVar8[1] = uVar14;
  *puVar8 = uVar15;
  return;
}

