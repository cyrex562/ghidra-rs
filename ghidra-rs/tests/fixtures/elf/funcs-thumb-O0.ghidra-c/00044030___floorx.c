
void __floorx(compiler_rt_f80__struct_2_Abi x)

{
  ushort uVar1;
  uint *puVar2;
  uint uVar3;
  uint *puVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  undefined2 uVar9;
  bool bVar10;
  f80 in_q0;
  f80 in_q1;
  uint in_stack_00000000;
  uint local_70 [2];
  int local_68;
  int local_64;
  uint local_60 [2];
  uint local_58;
  uint local_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  ushort local_40;
  undefined8 local_38;
  ushort local_30;
  
  uVar6 = x._12_4_;
  uVar5 = x._8_4_;
  puVar2 = (uint *)x.mantissa;
  uVar1 = (ushort)in_stack_00000000;
                    /* Unresolved local var: u80 e@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar8 = in_stack_00000000 & 0x7fff;
  if (0x403d < uVar8) {
LAB_00044068:
    *puVar2 = uVar5;
    puVar2[1] = uVar6;
    *(ushort *)(puVar2 + 2) = uVar1;
    return;
  }
  uVar7 = 0x80000000;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  if (((~in_stack_00000000 & 0x7fff) != 0) || (uVar5 == 0 && uVar6 == 0x80000000)) {
    if ((uVar8 == 0 && uVar5 == 0) && uVar6 == 0) goto LAB_00044068;
    uVar3 = uVar5 | uVar6;
    bVar10 = uVar3 == 0;
    if (bVar10) {
      uVar3 = 0xffff;
    }
    if (bVar10 && (in_stack_00000000 & uVar3) == 0) {
      *puVar2 = 0;
      puVar2[1] = 0;
      *(undefined2 *)(puVar2 + 2) = 0;
      return;
    }
  }
  uVar9 = 0xbfff;
  local_58 = uVar5;
  local_54 = uVar6;
  local_50 = uVar1;
  if ((short)uVar1 < 0) {
    puVar4 = local_60;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = 0;
    local_40 = 0xc03e;
    local_44 = 0x80000000;
    add_f80(in_q0,in_q1);
    local_54 = local_38._4_4_;
    local_58 = (uint)local_38;
    local_50 = local_30;
    local_48 = 0;
    local_44 = 0x80000000;
    local_40 = 0x403e;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_54 = local_38._4_4_;
    local_58 = (uint)local_38;
    local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_40 = (ushort)uVar8;
    local_48 = uVar5;
    local_44 = uVar6;
    add_f80(in_q0,in_q1);
    local_48 = (uint)local_38;
    local_44 = local_38._4_4_;
    local_64 = local_38._4_4_;
    local_68 = (uint)local_38;
  }
  else {
    puVar4 = local_70;
    local_48 = 0;
    local_40 = 0x403e;
    local_44 = 0x80000000;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_58 = (uint)local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_48 = 0;
    local_54 = local_38._4_4_;
    local_50 = local_30;
    local_40 = 0xc03e;
    local_44 = 0x80000000;
    add_f80(in_q0,in_q1);
    local_58 = (uint)local_38;
    local_40 = uVar1 | 0x8000;
    local_54 = local_38._4_4_;
    local_50 = local_30;
    local_48 = uVar5;
    local_44 = uVar6;
    add_f80(in_q0,in_q1);
    local_48 = (uint)local_38;
    local_44 = local_38._4_4_;
  }
  if (uVar8 < 0x3fff) {
    if ((uint)(int)(short)uVar1 < 0x80000000) {
      uVar7 = 0;
      uVar9 = 0;
    }
    *puVar2 = 0;
    puVar2[1] = uVar7;
    *(undefined2 *)(puVar2 + 2) = uVar9;
    return;
  }
  uVar8 = *puVar4;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  local_40 = (ushort)uVar8;
  if (((((~uVar8 & 0x7fff) == 0) && (local_48 != 0 || local_44 != -0x80000000)) ||
      (((uVar8 & 0x7fff) == 0 && local_48 == 0) && local_44 == 0)) ||
     (((short)local_40 < 0 || ((local_48 == 0 && local_44 == 0) && (uVar8 & 0xffff) == 0)))) {
    local_58 = uVar5;
    local_54 = uVar6;
    local_50 = uVar1;
  }
  else {
    local_58 = uVar5;
    local_54 = uVar6;
    local_50 = uVar1;
    add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
    local_58 = (uint)local_38;
    local_54 = local_38._4_4_;
    local_50 = local_30;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
    local_44 = -0x80000000;
    local_48 = 0;
    local_40 = -0x4001;
  }
  add_f80(in_q0,in_q1);
  *puVar2 = (uint)local_38;
  puVar2[1] = local_38._4_4_;
  *(ushort *)(puVar2 + 2) = local_30;
  return;
}

