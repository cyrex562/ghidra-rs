
void __sinx(compiler_rt_f80__struct_2_Abi x)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi b;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  uint in_stack_00000000;
  uint local_90;
  uint local_8c;
  ushort local_88 [2];
  undefined1 local_84 [8];
  undefined4 uStack_7c;
  ushort local_78;
  uint local_50;
  uint local_4c;
  ushort local_48;
  uint local_40;
  uint local_3c;
  ushort local_38;
  uint local_30;
  uint uStack_2c;
  ushort local_28;
  
  uVar5 = x._12_4_;
  uVar4 = x._8_4_;
  puVar2 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar1 = (ushort)in_stack_00000000;
  local_88[0] = uVar1;
                    /* Unresolved local var: f80[2] y@[DW_OP_breg13(sp): +64]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = in_stack_00000000 & 0x7fff;
  local_90 = uVar4;
  local_8c = uVar5;
  local_50 = uVar4;
  local_4c = uVar5;
  local_48 = uVar1;
  if (uVar3 == 0x7fff) {
    local_38 = uVar1 ^ 0x8000;
    local_40 = uVar4;
    local_3c = uVar5;
    add_f80(in_q0,in_q1);
LAB_00037c30:
    *puVar2 = local_30;
    puVar2[1] = uStack_2c;
    *(ushort *)(puVar2 + 2) = local_28;
    return;
  }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar6 = uVar4 ^ 0x2168c235 | uVar5 ^ 0xc90fdaa2;
  bVar7 = uVar6 == 0;
  if (bVar7) {
    uVar6 = 0x3ffe;
  }
                    /* Unresolved local var: u80 b_fraction@[???] */
  if ((!bVar7 || uVar3 != uVar6) &&
     (uVar3 < 0x3fff &&
      (uint)(0xc90fdaa2 < uVar5 || uVar5 + 0x36f0255e < (uint)(0x2168c234 < uVar4)) <=
      uVar3 - 0x3ffe)) {
    if (uVar3 < 0x3fdf) {
      if (uVar3 == 0) {
        b.mantissa._4_4_ = local_84._0_4_;
        b.mantissa._0_2_ = uVar1;
        b.mantissa._2_2_ = local_88[1];
        b._8_4_ = 0;
        b._12_4_ = 0x80000000;
        a._8_8_ = x._8_8_;
        a.mantissa = ZEXT48(&local_40);
        __mulxf3(a,b);
      }
      else {
        local_3c = 0x80000000;
        local_40 = 0;
        local_38 = 0x4077;
        add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        uStack_7c = uStack_2c;
        local_84._4_4_ = local_30;
        local_78 = local_28;
      }
      *puVar2 = uVar4;
      puVar2[1] = uVar5;
      *(ushort *)(puVar2 + 2) = uVar1;
      return;
    }
    sinx(in_q0,(i32)&local_30);
    goto LAB_00037c30;
  }
  uVar3 = rem_pio2l__func_45(in_q0,(f80 (*) [2])&local_90);
  switch(uVar3 & 3) {
  case 0:
    sinx(in_q0,(i32)&local_30);
    break;
  case 1:
    cosx(in_q0);
    break;
  case 2:
    sinx(in_q0,(i32)&local_30);
    goto LAB_00037d98;
  case 3:
    cosx(in_q0);
LAB_00037d98:
    *puVar2 = local_30;
    puVar2[1] = uStack_2c;
    *(ushort *)(puVar2 + 2) = local_28 ^ 0x8000;
    return;
  }
  *puVar2 = local_30;
  puVar2[1] = uStack_2c;
  *(ushort *)(puVar2 + 2) = local_28;
  return;
}

