
void __divhc3(u16 lhs_real,u16 lhs_imag,u16 rhs_real,u16 rhs_imag)

{
  bool bVar1;
  bool bVar2;
  u16 a;
  u16 a_00;
  u16 uVar3;
  uint uVar4;
  uint extraout_v0;
  uint extraout_v0_00;
  uint extraout_v0_01;
  uint extraout_v0_02;
  uint extraout_v0_03;
  uint extraout_v0_04;
  uint extraout_v0_05;
  uint extraout_v0_06;
  uint extraout_v0_07;
  uint uVar5;
  int *piVar6;
  u16 a_01;
  u16 a_02;
  ushort uVar7;
  ushort uVar8;
  undefined2 in_register_00000012;
  uint *puVar9;
  uint uVar10;
  f16 in_f12;
  f16 in_f14;
  uint in_stack_00000010;
  int local_58;
  int local_3c;
  undefined4 local_2c;
  
  uVar10 = (uint)rhs_imag;
                    /* Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f16 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f16) result@[???] */
  uVar4 = rhs_imag & 0x7fff;
  uVar5 = in_stack_00000010 & 0x7fff;
  if (uVar4 < 0x7c01) {
    if (uVar5 < 0x7c01) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg2(v0)]
                       Unresolved local var: i16 bInt@[DW_OP_reg3(v1)]
                       Unresolved local var: u16 aAbs@[DW_OP_reg2(v0)]
                       Unresolved local var: u16 bAbs@[DW_OP_reg3(v1)] */
      if (uVar5 == 0 && (rhs_imag & 0x7fff) == 0) {
        puVar9 = &__anon_973094274;
      }
      else if (uVar4 < uVar5) {
        puVar9 = &__anon_973094276;
      }
      else {
        puVar9 = &__anon_973094277;
        if (uVar4 == uVar5) {
          puVar9 = &__anon_973094274;
        }
      }
      if ((~puVar9[1] & 1 | *puVar9 & 0x80000000) == 0x80000000) {
        uVar4 = uVar5;
      }
    }
  }
  else {
    uVar4 = uVar5;
  }
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar5 = uVar4 >> 10;
  if (uVar5 == 0x1f) {
    local_58 = 0x7fffffff;
    if (0x7c00 < uVar4) {
      local_58 = -0x80000000;
    }
LAB_0005c784:
    if (local_58 + 0x80000001U < 2) {
      local_3c = 0;
    }
    else {
      ldexp__func_87(in_f12,-local_58);
      ldexp__func_87(in_f12,-local_58);
      in_stack_00000010 = extraout_v0_00;
      uVar10 = extraout_v0;
      local_3c = local_58;
    }
  }
  else {
    if (uVar5 != 0) {
      local_58 = uVar5 - 0xf;
      goto LAB_0005c784;
    }
    if (uVar4 != 0) {
      local_58 = -9 - LZCOUNT(uVar4 << 0x10);
      goto LAB_0005c784;
    }
    local_3c = 0;
    local_58 = -0x80000000;
  }
  a_01 = (u16)uVar10;
  __mulhf3(a_01,a_01);
  a_02 = (u16)in_stack_00000010;
  __mulhf3(a_02,a_02);
  add_f16(in_f12,in_f14);
  __mulhf3(lhs_imag,a_01);
  __mulhf3(rhs_real,a_02);
  add_f16(in_f12,in_f14);
  uVar3 = (u16)extraout_v0_01;
  __divhf3(a,uVar3);
  ldexp__func_87(in_f12,-local_3c);
  __mulhf3(rhs_real,a_01);
  __mulhf3(lhs_imag,a_02);
  add_f16(in_f12,in_f14);
  __divhf3(a_00,uVar3);
  ldexp__func_87(in_f12,-local_3c);
  uVar7 = (ushort)extraout_v0_03;
                    /* Unresolved local var: i16 aInt@[DW_OP_reg16(s0)]
                       Unresolved local var: i16 bInt@[DW_OP_reg16(s0)]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  if ((0x7c00 < (extraout_v0_02 & 0x7fff)) && (0x7c00 < (extraout_v0_03 & 0x7fff))) {
                    /* Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_reg7(a3)]
                       Unresolved local var: i16 bInt@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 aAbs@[???] */
    if ((extraout_v0_01 & 0x7fff) < 0x7c01) {
      if ((extraout_v0_01 & 0x7fff) == 0) {
        piVar6 = &__anon_973094274;
      }
      else {
        piVar6 = &__anon_973094277;
        if ((short)uVar3 < 0) {
          piVar6 = &__anon_973094276;
        }
      }
    }
    else {
      piVar6 = &__anon_973094272;
    }
    if (((piVar6[1] & 1U) != 0) && (*piVar6 == 0)) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: i16 aInt@[DW_OP_breg29(sp): +64]
                       Unresolved local var: i16 bInt@[DW_OP_breg29(sp): +64]
                       Unresolved local var: u16 aAbs@[DW_OP_reg4(a0)]
                       Unresolved local var: u16 bAbs@[DW_OP_reg4(a0)] */
      if (0x7c00 < (lhs_imag & 0x7fff)) {
        bVar2 = false;
        bVar1 = false;
        if (0x7c00 < (rhs_real & 0x7fff)) goto LAB_0005ca50;
      }
                    /* Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sgn@[DW_OP_reg5(a1)] */
      uVar7 = a_01 & 0xfc00 | 0x7c00;
      uVar3 = __mulhf3(uVar7,lhs_imag);
      uVar7 = __mulhf3(uVar7,rhs_real);
      goto LAB_0005ccac;
    }
    bVar1 = (lhs_imag & 0x7fff) == 0x7c00;
    bVar2 = (rhs_real & 0x7fff) == 0x7c00;
LAB_0005ca50:
    if ((((bool)(bVar1 | bVar2)) && ((uVar10 & 0x7c00) != 0x7c00)) &&
       ((in_stack_00000010 & 0x7c00) != 0x7c00)) {
                    /* Unresolved local var: f16 boxed_a@[???]
                       Unresolved local var: f16 boxed_b@[???] */
      uVar7 = 0;
      uVar8 = 0;
      if (bVar1) {
        uVar7 = 0x3c00;
      }
                    /* Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 sgn@[???] */
      if (bVar2) {
        uVar8 = 0x3c00;
      }
      uVar7 = uVar7 | lhs_imag & 0x8000;
      __mulhf3(uVar7,a_01);
                    /* Unresolved local var: u16 sgn@[???]
                       Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
      uVar8 = uVar8 | rhs_real & 0x8000;
      __mulhf3(uVar8,a_02);
      add_f16(in_f12,in_f14);
                    /* Unresolved local var: u16 productSign@[???]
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
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???] */
                    /* Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 aAbs@[???] */
      uVar3 = (ushort)extraout_v0_04 & 0x8000 | 0x7c00;
      if ((extraout_v0_04 & 0x7fff) == 0) {
        uVar3 = 0x7e00;
      }
      if (0x7c00 < (extraout_v0_04 & 0x7fff)) {
        uVar3 = (ushort)extraout_v0_04 | 0x200;
      }
      __mulhf3(uVar8,a_01);
      __mulhf3(uVar7,a_02);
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
      uVar7 = (ushort)extraout_v0_05 & 0x8000 | 0x7c00;
      if ((extraout_v0_05 & 0x7fff) == 0) {
        uVar7 = 0x7e00;
      }
      if (0x7c00 < (extraout_v0_05 & 0x7fff)) {
        uVar7 = (ushort)extraout_v0_05 | 0x200;
      }
      goto LAB_0005ccac;
    }
    if (((local_58 == 0x7fffffff) && ((lhs_imag & 0x7c00) != 0x7c00)) &&
       ((rhs_real & 0x7c00) != 0x7c00)) {
                    /* Unresolved local var: f16 boxed_c@[???]
                       Unresolved local var: f16 boxed_d@[???] */
      uVar7 = 0x3c00;
      uVar8 = 0x3c00;
                    /* Unresolved local var: u16 remove_sign@[???] */
      if ((uVar10 & 0x7fff) != 0x7c00) {
        uVar7 = 0;
      }
                    /* Unresolved local var: u16 remove_sign@[???] */
                    /* Unresolved local var: u16 mag@[DW_OP_reg3(v1)]
                       Unresolved local var: u16 sign_bit_mask@[???]
                       Unresolved local var: u16 sgn@[???] */
      uVar7 = uVar7 | a_01 & 0x8000;
      if ((in_stack_00000010 & 0x7fff) != 0x7c00) {
        uVar8 = 0;
      }
      __mulhf3(lhs_imag,uVar7);
                    /* Unresolved local var: u16 sgn@[???]
                       Unresolved local var: u16 mag@[???]
                       Unresolved local var: u16 sign_bit_mask@[???] */
      uVar8 = uVar8 | a_02 & 0x8000;
      __mulhf3(rhs_real,uVar8);
      add_f16(in_f12,in_f14);
                    /* Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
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
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 aAbs@[???] */
      uVar3 = (ushort)extraout_v0_06 & 0x8000;
      if ((extraout_v0_06 & 0x7fff) == 0x7c00) {
        uVar3 = 0x7e00;
      }
      if (0x7c00 < (extraout_v0_06 & 0x7fff)) {
        uVar3 = (ushort)extraout_v0_06 | 0x200;
      }
      __mulhf3(rhs_real,uVar7);
      __mulhf3(lhs_imag,uVar8);
      add_f16(in_f12,in_f14);
                    /* Unresolved local var: u16 productSign@[???]
                       Unresolved local var: u16 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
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
                       Unresolved local var: u16 bSignificand@[???] */
      uVar7 = (ushort)extraout_v0_07 & 0x8000;
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
      if ((extraout_v0_07 & 0x7fff) == 0x7c00) {
        uVar7 = 0x7e00;
      }
      if (0x7c00 < (extraout_v0_07 & 0x7fff)) {
        uVar7 = (ushort)extraout_v0_07 | 0x200;
      }
      goto LAB_0005ccac;
    }
  }
  uVar3 = (u16)extraout_v0_02;
LAB_0005ccac:
  local_2c = CONCAT22(uVar7,uVar3);
  *(undefined4 *)CONCAT22(in_register_00000012,lhs_real) = local_2c;
  return;
}

