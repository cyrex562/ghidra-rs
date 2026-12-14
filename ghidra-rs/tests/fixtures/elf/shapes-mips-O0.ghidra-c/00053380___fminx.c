
void __fminx(compiler_rt_f80__struct_2_Abi x,compiler_rt_f80__struct_2_Abi y)

{
  bool bVar1;
  bool bVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  uint *puVar5;
  undefined4 *puVar6;
  uint uVar7;
  uint uVar8;
  ushort in_stack_00000020;
  uint local_28;
  uint local_24;
  ushort local_20;
  undefined4 local_18 [4];
  
  uVar3 = y._8_4_;
  local_24 = x._12_4_;
  local_28 = x._8_4_;
  puVar6 = (undefined4 *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar8 = (uint)(short)in_stack_00000020;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar7 = (uint)(short)(ushort)y.mantissa;
  local_18[1] = y._12_4_;
  local_18[0]._0_2_ = y.exponent;
  local_18[0]._2_2_ = y._10_2_;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  local_20 = (ushort)y.mantissa;
  if (((uVar7 & 0x7fff) == 0x7fff) && (local_28 != 0 || local_24 != 0x80000000)) {
    puVar5 = local_18;
  }
  else {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
    if (((uVar8 & 0x7fff) != 0x7fff) || (puVar5 = &local_28, uVar3 == 0 && y._12_4_ == -0x80000000))
    {
      if ((short)(in_stack_00000020 ^ (ushort)y.mantissa) < 0) {
        puVar5 = local_18;
        if ((int)uVar7 < 0) {
          puVar5 = &local_28;
        }
      }
      else {
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
        if ((((((uVar7 & 0x7fff) != 0x7fff) || (local_28 == 0 && local_24 == 0x80000000)) &&
             (((uVar8 & 0x7fff) != 0x7fff || (uVar3 == 0 && y._12_4_ == -0x80000000)))) &&
            (((local_28 != 0 || ((in_stack_00000020 | (ushort)y.mantissa) & 0x7fff) != 0) ||
             uVar3 != 0) || (local_24 != 0 || y._12_4_ != 0))) &&
           ((local_28 != uVar3 || (local_24 ^ y._12_4_) != 0 || (uVar7 != uVar8)))) {
          if ((uVar7 & 0xffff8000) == (uVar8 & 0xffff8000)) {
            bVar1 = local_24 < (uint)y._12_4_;
            if ((local_24 ^ y._12_4_) == 0) {
              bVar1 = local_28 < (uint)uVar3;
            }
            bVar2 = (ushort)y.mantissa < in_stack_00000020;
            if ((ushort)y.mantissa == in_stack_00000020) {
              bVar2 = bVar1;
            }
            puVar5 = &local_28;
            if (((uVar7 & 0x8000) != 0) != bVar2) goto LAB_000534b0;
          }
          else {
            puVar5 = &local_28;
            if ((int)uVar7 < (int)uVar8) goto LAB_000534b0;
          }
        }
        puVar5 = local_18;
      }
    }
  }
LAB_000534b0:
  uVar3 = puVar5[1];
  uVar4 = *puVar5;
  *(undefined2 *)(puVar6 + 2) = *(undefined2 *)(puVar5 + 2);
  *puVar6 = uVar4;
  puVar6[1] = uVar3;
  return;
}

