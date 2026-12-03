
void __ceilx(compiler_rt_f80__struct_2_Abi x)

{
  int *piVar1;
  uint *puVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  f80 in_q0;
  f80 in_q1;
  ushort in_stack_00000000;
  uint local_70 [2];
  int local_68;
  int local_64;
  uint local_60 [2];
  int local_58;
  uint local_54;
  ushort local_50;
  int local_48;
  uint local_44;
  ushort local_40;
  undefined8 local_38;
  ushort local_30;
  
  uVar5 = x._12_4_;
  iVar4 = x._8_4_;
  piVar1 = (int *)x.mantissa;
                    /* Unresolved local var: u80 e@[???] */
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar3 = in_stack_00000000 & 0x7fff;
  if (uVar3 < 0x403e) {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if (((~in_stack_00000000 & 0x7fff) != 0) || (iVar4 == 0 && uVar5 == 0x80000000)) {
      if ((uVar3 == 0 && iVar4 == 0) && uVar5 == 0) goto LAB_0004377c;
      bVar7 = iVar4 == 0 && uVar5 == 0;
      if (iVar4 == 0 && uVar5 == 0) {
        bVar7 = in_stack_00000000 == 0;
      }
      if (bVar7) {
        *piVar1 = 0;
        piVar1[1] = 0;
        *(undefined2 *)(piVar1 + 2) = 0;
        return;
      }
    }
    uVar6 = (uint)(short)in_stack_00000000;
    local_58 = iVar4;
    local_54 = uVar5;
    if ((int)uVar6 < 0) {
      puVar2 = local_60;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = 0x80000000;
      local_40 = 0xc03e;
      local_48 = 0;
      add_f80(in_q0,in_q1);
      local_54 = local_38._4_4_;
      local_58 = (int)local_38;
      local_50 = local_30;
      local_44 = 0x80000000;
      local_48 = 0;
      local_40 = 0x403e;
      add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
      local_58 = (int)local_38;
      local_40 = in_stack_00000000 & 0x7fff;
      local_54 = local_38._4_4_;
      local_50 = local_30;
      local_48 = iVar4;
      local_44 = uVar5;
      add_f80(in_q0,in_q1);
      local_48 = (int)local_38;
      local_44 = local_38._4_4_;
      local_64 = local_38._4_4_;
      local_68 = (int)local_38;
    }
    else {
      puVar2 = local_70;
      local_44 = 0x80000000;
      local_40 = 0x403e;
      local_48 = 0;
      add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
      local_58 = (int)local_38;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
      local_44 = 0x80000000;
      local_54 = local_38._4_4_;
      local_50 = local_30;
      local_40 = 0xc03e;
      local_48 = 0;
      add_f80(in_q0,in_q1);
      local_58 = (int)local_38;
      local_40 = in_stack_00000000 | 0x8000;
      local_54 = local_38._4_4_;
      local_50 = local_30;
      local_48 = iVar4;
      local_44 = uVar5;
      add_f80(in_q0,in_q1);
      local_48 = (int)local_38;
      local_44 = local_38._4_4_;
    }
    if (0x3ffe < uVar3) {
      uVar6 = *puVar2;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
      local_40 = (ushort)uVar6;
      if (((((~uVar6 & 0x7fff) == 0) && (local_48 != 0 || local_44 != -0x80000000)) ||
          ((uint)(int)(short)local_40 < 0x80000000)) ||
         (((uVar6 & 0x7fff) == 0 && local_48 == 0) && local_44 == 0)) {
        local_58 = iVar4;
        local_54 = uVar5;
        local_50 = in_stack_00000000;
      }
      else {
        local_58 = iVar4;
        local_54 = uVar5;
        add_f80(in_q0,in_q1);
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
        local_48 = 0;
        local_44 = -0x80000000;
        local_40 = 0x3fff;
        local_54 = local_38._4_4_;
        local_58 = (int)local_38;
        local_50 = local_30;
      }
      add_f80(in_q0,in_q1);
      *piVar1 = (int)local_38;
      piVar1[1] = local_38._4_4_;
      *(ushort *)(piVar1 + 2) = local_30;
      return;
    }
    in_stack_00000000 = 0x8000;
    if (uVar6 < 0x80000000) {
      in_stack_00000000 = 0x3fff;
    }
    iVar4 = 0;
    uVar5 = ~((int)uVar6 >> 0x1f) & 0x80000000;
  }
LAB_0004377c:
  *piVar1 = iVar4;
  piVar1[1] = uVar5;
  *(ushort *)(piVar1 + 2) = in_stack_00000000;
  return;
}

