
void expFinalize(f128 pr,usize j,i32 m)

{
  undefined1 b [16];
  compiler_rt_f128__struct_0_Abi__struct_1 b_00;
  undefined1 b_01 [16];
  undefined1 b_02 [16];
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 *puVar5;
  undefined4 uVar6;
  undefined4 *puVar7;
  undefined4 uVar8;
  int iVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined1 a [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a_00;
  undefined1 a_01 [16];
  undefined1 a_02 [16];
  undefined1 x [16];
  undefined4 in_stack_ffffff38;
  i32 n;
  undefined4 in_stack_ffffff3c;
  undefined4 in_stack_ffffff40;
  undefined4 in_stack_ffffff44;
  undefined4 local_88;
  undefined4 local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  undefined4 local_74;
  i32 local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  i32 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  i32 local_30;
  undefined4 local_2c;
  
                    /* Unresolved local var: f128 x@[DW_OP_breg29(sp): +96]
                       Unresolved local var: f128 sj_hi@[???]
                       Unresolved local var: f128 sj_lo@[???]
                       Unresolved local var: f128 sj@[???] */
  a._12_4_ = SUB164((undefined1  [16])pr >> 0x60,0);
  iVar9 = SUB164((undefined1  [16])pr >> 0x40,0);
  puVar7 = SUB164((undefined1  [16])pr >> 0x20,0);
  puVar5 = SUB164(pr,0);
  a._8_4_ = &local_48;
  uVar6 = *(undefined4 *)((int)&exp2_tab[iVar9].hi + 8);
  uVar8 = *(undefined4 *)((int)&exp2_tab[iVar9].hi + 0xc);
  uVar11 = *(undefined4 *)((int)&exp2_tab[iVar9].lo + 0xc);
  uVar3 = *(undefined4 *)&exp2_tab[iVar9].hi;
  uVar4 = *(undefined4 *)((int)&exp2_tab[iVar9].hi + 4);
  uVar12 = *(undefined4 *)((int)&exp2_tab[iVar9].lo + 8);
  uVar13 = *(undefined4 *)((int)&exp2_tab[iVar9].lo + 4);
  uVar10 = *(undefined4 *)&exp2_tab[iVar9].lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a._0_4_ = &local_38;
  a._4_4_ = &local_58;
  b._4_4_ = in_stack_ffffff3c;
  b._0_4_ = in_stack_ffffff38;
  b._8_4_ = in_stack_ffffff40;
  b._12_4_ = in_stack_ffffff44;
  local_58 = uVar3;
  local_54 = uVar4;
  local_50 = uVar6;
  local_4c = uVar8;
  local_48 = uVar10;
  local_44 = uVar13;
  local_40 = uVar12;
  local_3c = uVar11;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  add_f128((f128)a,(f128)b);
  a_00.lo._0_4_ = &local_88;
  uVar1 = puVar7[1];
  a_00.lo._4_4_ = puVar7[3];
  uVar2 = *puVar7;
  a_00.hi._4_4_ = local_34;
  a_00.hi._0_4_ = local_38;
  b_00.lo._4_4_ = local_2c;
  b_00.lo._0_4_ = local_30;
  b_00.hi._0_4_ = uVar2;
  b_00.hi._4_4_ = uVar1;
  n = local_30;
  a_02._12_4_ = local_2c;
  __multf3(a_00,b_00);
  a_01._0_4_ = &local_38;
  a_01._4_4_ = &local_58;
  a_01._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_3c = local_7c;
  local_40 = local_80;
  local_44 = local_84;
  local_48 = local_88;
  b_01._4_4_ = a_02._12_4_;
  b_01._0_4_ = n;
  b_01._8_4_ = uVar2;
  b_01._12_4_ = uVar1;
  a_01._12_4_ = local_7c;
  local_58 = uVar10;
  local_54 = uVar13;
  local_50 = uVar12;
  local_4c = uVar11;
  add_f128((f128)a_01,(f128)b_01);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  a_02._0_4_ = &local_38;
  a_02._4_4_ = &local_58;
  a_02._8_4_ = &local_48;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_3c = local_2c;
  local_40 = local_30;
  local_48 = local_38;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_44 = local_34;
  b_02._4_4_ = a_02._12_4_;
  b_02._0_4_ = n;
  b_02._8_4_ = uVar2;
  b_02._12_4_ = uVar1;
  a_02._12_4_ = local_2c;
  a_02._12_4_ = local_2c;
  local_58 = uVar3;
  local_54 = uVar4;
  local_50 = uVar6;
  local_4c = uVar8;
  add_f128((f128)a_02,(f128)b_02);
  x._0_4_ = &local_68;
  x._4_4_ = &local_78;
  local_6c = local_2c;
  local_70 = local_30;
  local_74 = local_34;
  local_78 = local_38;
  x._12_4_ = a_02._12_4_;
  x._8_4_ = a._12_4_;
  ldexp__func_39((f128)x,n);
  puVar5[3] = local_5c;
  puVar5[2] = local_60;
  puVar5[1] = local_64;
  *puVar5 = local_68;
  return;
}

