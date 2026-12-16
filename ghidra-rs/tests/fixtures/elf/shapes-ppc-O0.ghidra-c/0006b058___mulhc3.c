
/* WARNING: Type propagation algorithm not settling */

compiler_rt_complexAbi_f16_compiler_rt_softFloatAbi_f16___Abi
__mulhc3(u16 lhs_real,u16 lhs_imag,u16 rhs_real,u16 rhs_imag)

{
  bool bVar1;
  f16 fVar3;
  f16 fVar4;
  f16 a;
  f16 b;
  f16 fVar5;
  f16 fVar6;
  ushort uVar7;
  f16 *pfVar2;
  ushort uVar8;
  ushort uVar9;
  f16 local_3c [2];
  f16 local_38 [28];
  
                    /* Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 b@[???]
                       Unresolved local var: f16 a@[???]
                       Unresolved local var: f16 d@[???]
                       Unresolved local var: f16 ac@[???]
                       Unresolved local var: f16 bd@[???]
                       Unresolved local var: f16 ad@[???]
                       Unresolved local var: f16 bc@[???]
                       Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???]
                       Unresolved local var: compiler_rt.Complex(f16) z@[???] */
  fVar3 = (f16)__mulhf3(lhs_real,rhs_real);
  fVar4 = (f16)__mulhf3(lhs_imag,rhs_imag);
  a = (f16)__mulhf3(lhs_real,rhs_imag);
  b = (f16)__mulhf3(lhs_imag,rhs_real);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
  fVar5 = add_f16(fVar3,-fVar4);
  fVar6 = add_f16(a,b);
                    /* Unresolved local var: i16 aInt@[DW_OP_reg21(r21)]
                       Unresolved local var: i16 bInt@[DW_OP_reg21(r21)] */
  if (((ushort)ABS(fVar5) < 0x7c01) || ((ushort)ABS(fVar6) < 0x7c01)) {
LAB_0006b320:
    local_38[0] = fVar5;
    pfVar2 = local_38;
    goto LAB_0006b328;
  }
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u16 remove_sign@[???] */
  if ((lhs_real & 0x7fff) == 0x7c00) {
    uVar9 = 0x3c00;
    uVar7 = 0x3c00;
    if ((lhs_imag & 0x7fff) != 0x7c00) {
      uVar7 = 0;
    }
joined_r0x0006b18c:
    if (0x7c00 < (rhs_real & 0x7fff)) {
      rhs_real = rhs_real & 0x8000;
    }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[???]
                       Unresolved local var: i16 bInt@[???] */
    if (0x7c00 < (rhs_imag & 0x7fff)) {
      rhs_imag = rhs_imag & 0x8000;
    }
    lhs_real = lhs_real & 0x8000 | uVar9;
    lhs_imag = lhs_imag & 0x8000 | uVar7;
    bVar1 = true;
  }
  else {
    bVar1 = false;
    if ((lhs_imag & 0x7fff) == 0x7c00) {
      uVar7 = 0x3c00;
      uVar9 = 0;
      goto joined_r0x0006b18c;
    }
  }
                    /* Unresolved local var: u16 remove_sign@[???] */
  uVar9 = rhs_imag & 0x7fff;
  if ((rhs_real & 0x7fff) == 0x7c00) {
    uVar7 = 0x3c00;
    uVar8 = 0x3c00;
    if (uVar9 != 0x7c00) {
      uVar8 = 0;
    }
joined_r0x0006b2bc:
    if (0x7c00 < (lhs_real & 0x7fff)) {
      lhs_real = lhs_real & 0x8000;
    }
    if (0x7c00 < (lhs_imag & 0x7fff)) {
      lhs_imag = lhs_imag & 0x8000;
    }
    rhs_real = uVar7 | rhs_real & 0x8000;
    rhs_imag = uVar8 | rhs_imag & 0x8000;
  }
  else {
    if (uVar9 == 0x7c00) {
      uVar7 = 0;
      uVar8 = 0x3c00;
      goto joined_r0x0006b2bc;
    }
    if (!bVar1) {
                    /* Unresolved local var: u16 remove_sign@[???] */
      if ((((ABS(fVar3) != FLOAT_UNKNOWN) && (ABS(fVar4) != FLOAT_UNKNOWN)) &&
          (ABS(a) != FLOAT_UNKNOWN)) && (ABS(b) != FLOAT_UNKNOWN)) goto LAB_0006b320;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg27(r27)]
                       Unresolved local var: i16 bInt@[DW_OP_reg27(r27)] */
      if (0x7c00 < (lhs_real & 0x7fff)) {
        lhs_real = lhs_real & 0x8000;
      }
      if (0x7c00 < (lhs_imag & 0x7fff)) {
        lhs_imag = lhs_imag & 0x8000;
      }
      if (0x7c00 < (rhs_real & 0x7fff)) {
        rhs_real = rhs_real & 0x8000;
      }
      if (0x7c00 < uVar9) {
        rhs_imag = rhs_imag & 0x8000;
      }
    }
  }
  fVar3 = (f16)__mulhf3(lhs_real,rhs_real);
  fVar4 = (f16)__mulhf3(lhs_imag,rhs_imag);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
  fVar3 = add_f16(fVar3,-fVar4);
                    /* Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 bExponent@[DW_OP_breg3(r3): 0; DW_OP_lit10;
                       DW_OP_shr; DW_OP_lit31; DW_OP_and; DW_OP_stack_value]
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
                       Unresolved local var: u16 bSignificand@[DW_OP_breg3(r3): 0; DW_OP_constu:
                       1023; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  fVar6 = FLOAT_UNKNOWN;
  local_3c[0] = FLOAT_UNKNOWN;
  if (ABS(fVar3) != FLOAT_UNKNOWN) {
    local_3c[0] = (f16)((ushort)fVar3 & 0x8000 | 0x7c00);
  }
  if (0x7c00 < (ushort)ABS(fVar3)) {
    local_3c[0] = (f16)((ushort)fVar3 | 0x200);
  }
  fVar3 = (f16)__mulhf3(lhs_real,rhs_imag);
  fVar4 = (f16)__mulhf3(lhs_imag,rhs_real);
  fVar3 = add_f16(fVar3,fVar4);
                    /* Unresolved local var: u16 bExponent@[DW_OP_breg3(r3): 0; DW_OP_lit10;
                       DW_OP_shr; DW_OP_lit31; DW_OP_and; DW_OP_stack_value]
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
                       Unresolved local var: u16 bSignificand@[DW_OP_breg3(r3): 0; DW_OP_constu:
                       1023; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if (ABS(fVar3) != FLOAT_UNKNOWN) {
    fVar6 = (f16)((ushort)fVar3 & 0x8000 | 0x7c00);
  }
  if (0x7c00 < (ushort)ABS(fVar3)) {
    fVar6 = (f16)((ushort)fVar3 | 0x200);
  }
  pfVar2 = local_3c;
LAB_0006b328:
  pfVar2[1] = fVar6;
  return (compiler_rt_complexAbi_f16_compiler_rt_softFloatAbi_f16___Abi)(*(uint *)pfVar2 >> 0x10);
}

