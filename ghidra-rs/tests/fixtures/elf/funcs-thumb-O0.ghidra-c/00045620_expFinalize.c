
void expFinalize(usize j,i32 m)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  undefined4 *puVar1;
  undefined4 uVar2;
  undefined4 in_r2;
  undefined4 uVar3;
  undefined4 in_r3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  int in_stack_00000008;
  undefined8 local_88;
  undefined8 uStack_80;
  u64 local_78;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined4 local_58;
  undefined4 local_54;
  undefined4 local_50;
  undefined4 local_4c;
  u64 local_48;
  undefined8 uStack_40;
  u64 local_38;
  undefined4 local_30;
  undefined4 local_2c;
  
                    /* Unresolved local var: f128 x@[DW_OP_breg13(sp): +72]
                       Unresolved local var: f128 sj_hi@[???]
                       Unresolved local var: f128 sj_lo@[???]
                       Unresolved local var: f128 sj@[???] */
  puVar1 = (undefined4 *)(DAT_00045764 + 0x4564c + in_stack_00000008 * 0x20);
  uVar2 = *puVar1;
  uVar3 = puVar1[1];
  uVar6 = puVar1[5];
  uVar7 = puVar1[6];
  uVar8 = puVar1[7];
  uStack_40 = *(undefined8 *)(puVar1 + 6);
  uVar4 = puVar1[2];
  uVar5 = puVar1[3];
  uVar9 = puVar1[4];
  local_48 = *(u64 *)(puVar1 + 4);
  local_58 = uVar2;
  local_54 = uVar3;
  local_50 = uVar4;
  local_4c = uVar5;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  b.lo._4_4_ = local_2c;
  b.lo._0_4_ = local_30;
  b.hi._0_4_ = in_r2;
  b.hi._4_4_ = in_r3;
  a.lo._4_4_ = local_2c;
  a.lo._0_4_ = &local_88;
  a.hi = local_38;
  __multf3(a,b);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_48 = local_88;
  uStack_40 = uStack_80;
  local_58 = uVar9;
  local_54 = uVar6;
  local_50 = uVar7;
  local_4c = uVar8;
  add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  local_48 = local_38;
  local_58 = uVar2;
  local_54 = uVar3;
  local_50 = uVar4;
  local_4c = uVar5;
  add_f128((f128)in_q0,(f128)in_q1);
  local_78 = local_38;
  ldexp__func_48((f128)in_q0,(i32)&local_68);
  *(undefined8 *)j = local_68;
  *(undefined8 *)(j + 8) = uStack_60;
  return;
}

