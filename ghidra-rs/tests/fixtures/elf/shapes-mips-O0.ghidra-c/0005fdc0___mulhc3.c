
void __mulhc3(u16 lhs_real,u16 lhs_imag,u16 rhs_real,u16 rhs_imag)

{
  u16 uVar1;
  u16 uVar2;
  u16 uVar3;
  u16 uVar4;
  ushort uVar5;
  uint extraout_v0;
  uint extraout_v0_00;
  uint extraout_v0_01;
  uint extraout_v0_02;
  ushort uVar6;
  ushort uVar7;
  undefined2 in_register_00000012;
  ushort *puVar8;
  f16 in_f12;
  f16 in_f14;
  ushort in_stack_00000010;
  ushort local_30 [2];
  ushort local_2c [2];
  
                    /* Unresolved local var: f16 d@[???]
                       Unresolved local var: f16 a@[???]
                       Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 ac@[???]
                       Unresolved local var: f16 b@[???]
                       Unresolved local var: f16 bd@[???]
                       Unresolved local var: f16 ad@[???]
                       Unresolved local var: f16 bc@[???]
                       Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???]
                       Unresolved local var: compiler_rt.Complex(f16) z@[???] */
  uVar1 = __mulhf3(lhs_imag,rhs_imag);
  uVar2 = __mulhf3(rhs_real,in_stack_00000010);
  uVar3 = __mulhf3(lhs_imag,in_stack_00000010);
  uVar4 = __mulhf3(rhs_real,rhs_imag);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
  add_f16(in_f12,in_f14);
  add_f16(in_f12,in_f14);
  uVar5 = (ushort)extraout_v0_00;
                    /* Unresolved local var: i16 aInt@[DW_OP_reg23(s7)]
                       Unresolved local var: i16 bInt@[DW_OP_reg23(s7)]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if (((extraout_v0 & 0x7fff) < 0x7c01) || ((extraout_v0_00 & 0x7fff) < 0x7c01)) {
LAB_000600b0:
    local_2c[0] = (ushort)extraout_v0;
    puVar8 = local_2c;
    goto LAB_000600b8;
  }
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u16 remove_sign@[???] */
  if ((lhs_imag & 0x7fff) == 0x7c00) {
    uVar7 = 0x3c00;
    uVar6 = 0x3c00;
    if ((rhs_real & 0x7fff) != 0x7c00) {
      uVar7 = 0;
    }
LAB_0005ff0c:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg17(s1)]
                       Unresolved local var: i16 bInt@[DW_OP_reg17(s1)] */
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[DW_OP_reg4(a0)]
                       Unresolved local var: u16 sgn@[???] */
    rhs_real = uVar7 | rhs_real & 0x8000;
    if (0x7c00 < (rhs_imag & 0x7fff)) {
      rhs_imag = rhs_imag & 0x8000;
    }
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[DW_OP_reg3(v1)]
                       Unresolved local var: u16 sgn@[???] */
    if (0x7c00 < (in_stack_00000010 & 0x7fff)) {
      in_stack_00000010 = in_stack_00000010 & 0x8000;
    }
    lhs_imag = uVar6 | lhs_imag & 0x8000;
    uVar6 = 1;
  }
  else {
    uVar6 = 0;
    if ((rhs_real & 0x7fff) == 0x7c00) {
      uVar7 = 0x3c00;
      goto LAB_0005ff0c;
    }
  }
                    /* Unresolved local var: u16 remove_sign@[???] */
  uVar7 = in_stack_00000010 & 0x7fff;
  if ((rhs_imag & 0x7fff) == 0x7c00) {
    uVar6 = 0x3c00;
    uVar5 = 0x3c00;
    if (uVar7 != 0x7c00) {
      uVar6 = 0;
    }
LAB_0005ff74:
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg19(s3)]
                       Unresolved local var: i16 bInt@[DW_OP_reg19(s3)] */
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[DW_OP_reg3(v1)]
                       Unresolved local var: u16 sgn@[???] */
    in_stack_00000010 = uVar6 | in_stack_00000010 & 0x8000;
    if (0x7c00 < (lhs_imag & 0x7fff)) {
      lhs_imag = lhs_imag & 0x8000;
    }
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[DW_OP_reg2(v0)]
                       Unresolved local var: u16 sgn@[???] */
    if (0x7c00 < (rhs_real & 0x7fff)) {
      rhs_real = rhs_real & 0x8000;
    }
    rhs_imag = uVar5 | rhs_imag & 0x8000;
  }
  else {
    if (uVar7 == 0x7c00) {
      uVar5 = 0;
      uVar6 = 0x3c00;
      goto LAB_0005ff74;
    }
    if (uVar6 == 0) {
                    /* Unresolved local var: u16 remove_sign@[???] */
      if (((((uVar1 & 0x7fff) != 0x7c00) && ((uVar2 & 0x7fff) != 0x7c00)) &&
          ((uVar3 & 0x7fff) != 0x7c00)) && ((uVar4 & 0x7fff) != 0x7c00)) goto LAB_000600b0;
      if (0x7c00 < uVar7) {
        in_stack_00000010 = in_stack_00000010 & 0x8000;
      }
      if (0x7c00 < (rhs_imag & 0x7fff)) {
        rhs_imag = rhs_imag & 0x8000;
      }
      if (0x7c00 < (rhs_real & 0x7fff)) {
        rhs_real = rhs_real & 0x8000;
      }
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
      if (0x7c00 < (lhs_imag & 0x7fff)) {
        lhs_imag = lhs_imag & 0x8000;
      }
    }
  }
  __mulhf3(lhs_imag,rhs_imag);
  __mulhf3(rhs_real,in_stack_00000010);
  add_f16(in_f12,in_f14);
                    /* Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 bExponent@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 minNormalRep@[???]
                       Unresolved local var: u16 aExponent@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  puVar8 = local_30;
  local_30[0] = (ushort)extraout_v0_01 & 0x8000 | 0x7c00;
  if ((extraout_v0_01 & 0x7fff) == 0) {
    local_30[0] = 0x7e00;
  }
  if (0x7c00 < (extraout_v0_01 & 0x7fff)) {
    local_30[0] = (ushort)extraout_v0_01 | 0x200;
  }
  __mulhf3(lhs_imag,in_stack_00000010);
  __mulhf3(rhs_real,rhs_imag);
  add_f16(in_f12,in_f14);
                    /* Unresolved local var: u16 bExponent@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 minNormalRep@[???]
                       Unresolved local var: u16 aExponent@[???]
                       Unresolved local var: u16 bSignificand@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  uVar5 = (ushort)extraout_v0_02 & 0x8000 | 0x7c00;
  if ((extraout_v0_02 & 0x7fff) == 0) {
    uVar5 = 0x7e00;
  }
  if (0x7c00 < (extraout_v0_02 & 0x7fff)) {
    uVar5 = (ushort)extraout_v0_02 | 0x200;
  }
LAB_000600b8:
  puVar8[1] = uVar5;
  *(undefined4 *)CONCAT22(in_register_00000012,lhs_real) = *(undefined4 *)puVar8;
  return;
}

