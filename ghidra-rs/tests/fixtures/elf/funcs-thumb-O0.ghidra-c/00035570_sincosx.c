
void sincosx(compiler_rt_f80__struct_2_Abi x,compiler_rt_f80__struct_2_Abi *r_sin,
            compiler_rt_f80__struct_2_Abi *r_cos)

{
  compiler_rt_f80__struct_2_Abi b;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  bool bVar6;
  f80 in_q0;
  f80 in_q1;
  compiler_rt_f80__struct_2_Abi a;
  uint local_88;
  uint local_84;
  ushort local_80 [2];
  f80 local_7c [2];
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  uint local_38;
  uint local_34;
  ushort local_30;
  
                    /* Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 c@[???] */
  uVar2 = x.mantissa._4_4_;
  uVar1 = (uint)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: f80[2] y@[DW_OP_breg13(sp): +48]
                       Unresolved local var: f80 s@[???]
                       Unresolved local var: f80 c@[???]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar3 = x._8_4_ & 0x7fff;
  uVar4 = x.exponent;
  local_80[0] = uVar4;
  local_88 = uVar1;
  local_84 = uVar2;
  if (uVar3 == 0x7fff) {
                    /* Unresolved local var: f80 result@[???] */
    local_40 = uVar4 ^ 0x8000;
    local_58 = uVar1;
    local_54 = uVar2;
    local_50 = uVar4;
    local_48 = uVar1;
    local_44 = uVar2;
    add_f80(in_q0,in_q1);
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30;
    goto LAB_00035854;
  }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar5 = uVar1 ^ 0x2168c235 | uVar2 ^ 0xc90fdaa2;
  bVar6 = uVar5 == 0;
  if (bVar6) {
    uVar5 = 0x3ffe;
  }
                    /* Unresolved local var: u80 b_fraction@[???] */
  if ((!bVar6 || uVar3 != uVar5) &&
     (uVar3 < 0x3fff &&
      (uint)(0xc90fdaa2 < uVar2 || uVar2 + 0x36f0255e < (uint)(0x2168c234 < uVar1)) <=
      uVar3 - 0x3ffe)) {
    if (uVar3 < 0x3fbf) {
      if (uVar3 == 0) {
        b.mantissa._4_4_ = local_7c[0]._0_4_;
        b.mantissa._0_2_ = uVar4;
        b.mantissa._2_2_ = local_80[1];
        b._8_4_ = 0;
        b._12_4_ = 0x80000000;
        a._8_8_ = x.mantissa;
        a.mantissa = ZEXT48(&local_38);
        __mulxf3(a,b);
      }
      local_54 = 0x80000000;
      local_58 = 0;
      local_50 = 0x3fff;
      local_48 = uVar1;
      local_44 = uVar2;
      local_40 = uVar4;
      add_f80(in_q0,in_q1);
      local_48 = uVar1;
      local_44 = uVar2;
      local_40 = uVar4;
    }
    else {
      sinx(in_q0,(i32)&local_48);
      cosx(in_q0);
    }
    goto LAB_00035854;
  }
  uVar3 = rem_pio2l__func_45(in_q0,(f80 (*) [2])&local_88);
  sinx(in_q0,(i32)&local_48);
  cosx(in_q0);
  uVar1 = local_38;
  uVar2 = local_34;
  switch(uVar3 & 3) {
  case 0:
    uVar4 = local_30;
    break;
  case 1:
    uVar1 = local_48;
    uVar2 = local_44;
    local_48 = local_38;
    local_44 = local_34;
    uVar4 = local_40 ^ 0x8000;
    local_40 = local_30;
    break;
  case 2:
    uVar4 = local_30 ^ 0x8000;
    local_38 = local_48;
    local_34 = local_44;
    local_30 = local_40;
    goto LAB_000357cc;
  case 3:
    uVar1 = local_48;
    uVar2 = local_44;
    uVar4 = local_40;
LAB_000357cc:
    local_48 = local_38;
    local_44 = local_34;
    local_40 = local_30 ^ 0x8000;
  }
  local_30 = uVar4;
  local_34 = uVar2;
  local_38 = uVar1;
LAB_00035854:
  r_sin->exponent = local_40;
  *(uint *)&r_sin->mantissa = local_48;
  *(uint *)((int)&r_sin->mantissa + 4) = local_44;
  *(uint *)&r_cos->mantissa = local_38;
  *(uint *)((int)&r_cos->mantissa + 4) = local_34;
  r_cos->exponent = local_30;
  return;
}

