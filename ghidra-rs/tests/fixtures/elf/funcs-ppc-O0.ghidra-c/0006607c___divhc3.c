
compiler_rt_complexAbi_f16_compiler_rt_softFloatAbi_f16___Abi
__divhc3(u16 lhs_real,u16 lhs_imag,u16 rhs_real,u16 rhs_imag)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_complexAbi_f16_compiler_rt_softFloatAbi_f16___Abi cVar3;
  ulonglong uVar4;
  f16 fVar5;
  f16 fVar6;
  f16 fVar7;
  ushort uVar8;
  ushort uVar9;
  int iVar10;
  int *piVar11;
  uint *puVar12;
  ulonglong uVar13;
  f16 local_3c;
  
                    /* Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f16 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f16) result@[???] */
  uVar13 = (ulonglong)rhs_real & 0x7fff;
  uVar4 = (ulonglong)rhs_imag & 0x7fff;
  if (uVar13 < 0x7c01) {
    if (uVar4 < 0x7c01) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg4(r4)]
                       Unresolved local var: i16 bInt@[DW_OP_reg3(r3)]
                       Unresolved local var: u16 aAbs@[DW_OP_reg4(r4)]
                       Unresolved local var: u16 bAbs@[DW_OP_reg3(r3)] */
      if ((rhs_imag & 0x7fff) == 0 && (rhs_real & 0x7fff) == 0) {
LAB_00066120:
        puVar12 = &__anon_939538870;
      }
      else if (uVar13 < uVar4) {
        puVar12 = &__anon_939538872;
      }
      else {
        if (uVar13 == uVar4) goto LAB_00066120;
        puVar12 = &__anon_939538873;
      }
      if ((~*puVar12 & 0x80000000) == 0 && (~puVar12[1] & 0x1000000) == 0) goto LAB_00066144;
    }
    uVar4 = uVar13;
  }
LAB_00066144:
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar13 = uVar4 >> 10;
  if (uVar13 == 0x1f) {
    uVar13 = 0xffffffff80000000;
    if (uVar4 < 0x7c01) {
      uVar13 = 0x7fffffff;
    }
LAB_00066190:
    iVar10 = 0;
    if (1 < (uVar13 + 0x80000001 & 0xffffffff)) {
      iVar10 = -(int)uVar13;
      rhs_real = (u16)ldexp__func_87((f16)rhs_real,iVar10);
      rhs_imag = (u16)ldexp__func_87((f16)rhs_imag,iVar10);
      iVar10 = (int)uVar13;
    }
  }
  else {
    if (uVar13 != 0) {
      uVar13 = uVar13 - 0xf;
      goto LAB_00066190;
    }
    if (uVar4 != 0) {
      uVar13 = -LZCOUNT((int)(uVar4 << 0x10)) - 9;
      goto LAB_00066190;
    }
    iVar10 = 0;
    uVar13 = 0xffffffff80000000;
  }
  fVar5 = (f16)__mulhf3(rhs_real,rhs_real);
  fVar6 = (f16)__mulhf3(rhs_imag,rhs_imag);
  fVar5 = add_f16(fVar5,fVar6);
  fVar6 = (f16)__mulhf3(lhs_real,rhs_real);
  fVar7 = (f16)__mulhf3(lhs_imag,rhs_imag);
  fVar6 = add_f16(fVar6,fVar7);
  fVar6 = (f16)__divhf3((u16)fVar6,(u16)fVar5);
  local_3c = ldexp__func_87(fVar6,-iVar10);
  fVar6 = (f16)__mulhf3(lhs_imag,rhs_real);
  fVar7 = (f16)__mulhf3(lhs_real,rhs_imag);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
  fVar6 = add_f16(fVar6,-fVar7);
  fVar6 = (f16)__divhf3((u16)fVar6,(u16)fVar5);
  fVar6 = ldexp__func_87(fVar6,-iVar10);
                    /* Unresolved local var: i16 aInt@[DW_OP_reg24(r24)]
                       Unresolved local var: i16 bInt@[DW_OP_reg24(r24)] */
  if (((ushort)ABS(local_3c) < 0x7c01) || ((ushort)ABS(fVar6) < 0x7c01)) goto LAB_00066564;
                    /* Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg23(r23)]
                       Unresolved local var: i16 bInt@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if ((ushort)ABS(fVar5) < 0x7c01) {
    if (ABS(fVar5) == FLOAT_UNKNOWN) {
      piVar11 = &__anon_939538870;
    }
    else if ((short)fVar5 < 0) {
      piVar11 = &__anon_939538872;
    }
    else {
      piVar11 = &__anon_939538873;
    }
  }
  else {
    piVar11 = &__anon_939538868;
  }
  if ((~piVar11[1] & 0x1000000U) == 0 && *piVar11 == 0) {
    if (0x7c00 < (lhs_real & 0x7fff)) {
      bVar2 = false;
      bVar1 = false;
      if (0x7c00 < (lhs_imag & 0x7fff)) goto LAB_00066374;
    }
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sgn@[DW_OP_reg27(r27)] */
    uVar8 = rhs_real & 0xfc00 | 0x7c00;
    local_3c = (f16)__mulhf3(uVar8,lhs_real);
    __mulhf3(uVar8,lhs_imag);
  }
  else {
    bVar1 = (lhs_real & 0x7fff) == 0x7c00;
    bVar2 = (lhs_imag & 0x7fff) == 0x7c00;
LAB_00066374:
    if (((!(bool)(bVar1 | bVar2)) || ((rhs_real & 0x7c00) == 0x7c00)) ||
       ((rhs_imag & 0x7c00) == 0x7c00)) {
      if ((((uVar13 & 0xffffffff) == 0x7fffffff) && ((lhs_real & 0x7c00) != 0x7c00)) &&
         ((lhs_imag & 0x7c00) != 0x7c00)) {
                    /* Unresolved local var: f16 boxed_c@[???]
                       Unresolved local var: f16 boxed_d@[???]
                       Unresolved local var: u16 remove_sign@[???] */
        uVar8 = 0x3c00;
        uVar9 = 0x3c00;
        if (ABS((float2)rhs_real) != FLOAT_UNKNOWN) {
          uVar9 = 0;
        }
                    /* Unresolved local var: u16 sgn@[???]
                       Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
        uVar9 = uVar9 | rhs_real & 0x8000;
        if (ABS((float2)rhs_imag) != FLOAT_UNKNOWN) {
          uVar8 = 0;
        }
                    /* Unresolved local var: u16 mag@[DW_OP_reg3(r3)]
                       Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 sgn@[???] */
        uVar8 = uVar8 | rhs_imag & 0x8000;
        fVar5 = (f16)__mulhf3(lhs_real,uVar9);
        fVar6 = (f16)__mulhf3(lhs_imag,uVar8);
        fVar5 = add_f16(fVar5,fVar6);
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
        local_3c = FLOAT_UNKNOWN;
        if (ABS(fVar5) != FLOAT_UNKNOWN) {
          local_3c = (f16)((ushort)fVar5 & 0x8000);
        }
        if (0x7c00 < (ushort)ABS(fVar5)) {
          local_3c = (f16)((ushort)fVar5 | 0x200);
        }
        fVar5 = (f16)__mulhf3(lhs_imag,uVar9);
        fVar6 = (f16)__mulhf3(lhs_real,uVar8);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
        add_f16(fVar5,-fVar6);
                    /* Unresolved local var: u16 bExponent@[DW_OP_breg4(r4): 0; DW_OP_lit10;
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
                       Unresolved local var: u16 bSignificand@[DW_OP_breg4(r4): 0; DW_OP_constu:
                       1023; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
      }
    }
    else {
                    /* Unresolved local var: f16 boxed_a@[???]
                       Unresolved local var: f16 boxed_b@[???] */
      uVar9 = 0x3c00;
      uVar8 = 0x3c00;
      if (!bVar1) {
        uVar8 = 0;
      }
                    /* Unresolved local var: u16 mag@[DW_OP_reg5(r5)]
                       Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 sgn@[???] */
      uVar8 = uVar8 | lhs_real & 0x8000;
      if (!bVar2) {
        uVar9 = 0;
      }
                    /* Unresolved local var: u16 mag@[DW_OP_reg3(r3)]
                       Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 sgn@[???] */
      uVar9 = uVar9 | lhs_imag & 0x8000;
      fVar5 = (f16)__mulhf3(uVar8,rhs_real);
      fVar6 = (f16)__mulhf3(uVar9,rhs_imag);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
      fVar5 = add_f16(fVar5,-fVar6);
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
      local_3c = FLOAT_UNKNOWN;
      if (ABS(fVar5) != FLOAT_UNKNOWN) {
        local_3c = (f16)((ushort)fVar5 & 0x8000 | 0x7c00);
      }
      if (0x7c00 < (ushort)ABS(fVar5)) {
        local_3c = (f16)((ushort)fVar5 | 0x200);
      }
      fVar5 = (f16)__mulhf3(uVar9,rhs_real);
      fVar6 = (f16)__mulhf3(uVar8,rhs_imag);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
      add_f16(fVar5,-fVar6);
                    /* Unresolved local var: u16 bExponent@[DW_OP_breg4(r4): 0; DW_OP_lit10;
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
                       Unresolved local var: u16 bSignificand@[DW_OP_breg4(r4): 0; DW_OP_constu:
                       1023; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
    }
  }
LAB_00066564:
  cVar3.real = 0;
  cVar3.imag = (u16)local_3c;
  return cVar3;
}

