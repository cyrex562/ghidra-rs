
void __fmaxx(compiler_rt_f80__struct_2_Abi x,compiler_rt_f80__struct_2_Abi y)

{
  undefined2 uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  undefined4 *puVar5;
  uint *puVar6;
  undefined4 uVar7;
  ushort uVar8;
  bool bVar9;
  ushort in_stack_00000010;
  uint local_48;
  uint uStack_44;
  uint local_40;
  undefined4 local_38 [2];
  uint local_30;
  
  uVar7 = y._8_4_;
  uStack_44 = x._12_4_;
  local_48 = x._8_4_;
  puVar5 = (undefined4 *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar2 = (ushort)y.mantissa;
  local_40 = CONCAT22(local_40._2_2_,uVar2);
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  local_30 = CONCAT22(local_30._2_2_,in_stack_00000010);
  local_38[1] = y._12_4_;
  local_38[0]._0_2_ = y.exponent;
  local_38[0]._2_2_ = y._10_2_;
  puVar6 = local_38;
  if (((~local_40 & 0x7fff) == 0) && (local_48 != 0 || uStack_44 != 0x80000000)) goto LAB_00041340;
                    /* Unresolved local var: math.F80 b_rep@[???]
                       Unresolved local var: math.F80 a_rep@[???] */
  if (((~local_30 & 0x7fff) != 0) || (uVar7 == 0 && (y._12_4_ ^ 0x80000000) == 0)) {
    uVar3 = (uint)uVar2;
    uVar4 = (uint)in_stack_00000010;
    if ((short)(in_stack_00000010 ^ uVar2) < 0) {
      puVar6 = local_38;
      if (-1 < (short)uVar2) {
        puVar6 = &local_48;
      }
      goto LAB_00041340;
    }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if ((((~uVar3 & 0x7fff) != 0 || local_48 == 0 && uStack_44 == 0x80000000) &&
        ((~uVar4 & 0x7fff) != 0 || uVar7 == 0 && (y._12_4_ ^ 0x80000000) == 0)) &&
       (((local_48 != 0 || ((in_stack_00000010 | uVar2) & 0x7fff) != 0) || uVar7 != 0) ||
        (uStack_44 != 0 || y._12_4_ != 0))) {
      bVar9 = local_48 == uVar7 && uStack_44 == y._12_4_;
      if (local_48 == uVar7 && uStack_44 == y._12_4_) {
        bVar9 = uVar3 == uVar4;
      }
      if (!bVar9) {
        uVar8 = uVar2 & 0x8000;
        if (uVar8 != (in_stack_00000010 & 0x8000)) {
          if ((short)in_stack_00000010 <= (short)uVar2) {
            puVar6 = &local_48;
          }
          goto LAB_00041340;
        }
        if ((uVar2 & 0x8000) != 0) {
          uVar8 = 1;
        }
        if (uVar8 != (uVar3 <= uVar4 &&
                     (uint)((uint)y._12_4_ < uStack_44 ||
                           uStack_44 - y._12_4_ < (uint)((uint)uVar7 <= local_48)) <= uVar3 - uVar4)
           ) goto LAB_00041340;
      }
    }
  }
  puVar6 = &local_48;
LAB_00041340:
  uVar7 = puVar6[1];
  uVar1 = *(undefined2 *)(puVar6 + 2);
  *puVar5 = *puVar6;
  puVar5[1] = uVar7;
  *(undefined2 *)(puVar5 + 2) = uVar1;
  return;
}

