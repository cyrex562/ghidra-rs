
compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi
__mulhc3(f16 lhs_real,f16 lhs_imag,f16 rhs_real,f16 rhs_imag)

{
  u16 uVar1;
  u16 a;
  u16 a_00;
  u16 a_01;
  u16 a_02;
  u16 a_03;
  float fVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi cVar8;
  uint uVar9;
  f16 fVar10;
  u16 *puVar11;
  bool bVar12;
  undefined4 uVar13;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi extraout_s0;
  u16 auStack_6e [2];
  u16 uStack_6a;
  
                    /* Unresolved local var: f16 a@[???]
                       Unresolved local var: f16 b@[???]
                       Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 d@[???]
                       Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???] */
  fVar2 = (float)__aeabi_h2f((u16)lhs_real);
  fVar3 = (float)__aeabi_h2f((u16)rhs_imag);
  fVar4 = (float)__aeabi_h2f((u16)rhs_real);
  fVar5 = (float)__aeabi_h2f((u16)lhs_imag);
  uVar1 = __aeabi_f2h((u32)(fVar2 * fVar3));
  fVar6 = (float)__aeabi_h2f(uVar1);
  a = __aeabi_f2h((u32)(fVar5 * fVar4));
  fVar7 = (float)__aeabi_h2f(a);
  a_00 = __aeabi_f2h((u32)(fVar5 * fVar3));
  fVar3 = (float)__aeabi_h2f(a_00);
  a_01 = __aeabi_f2h((u32)(fVar2 * fVar4));
  fVar2 = (float)__aeabi_h2f(a_01);
  a_02 = __aeabi_f2h((u32)(fVar7 + fVar6));
  a_03 = __aeabi_f2h((u32)(fVar2 - fVar3));
  cVar8 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)__aeabi_h2f(a_03);
  if ((!NAN((float)cVar8)) ||
     (cVar8 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)__aeabi_h2f(a_02),
     !NAN((float)cVar8))) {
LAB_0004a2bc:
    puVar11 = &uStack_6a;
    goto LAB_0004a2cc;
  }
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u16 remove_sign@[???] */
  if (ABS(lhs_real) == FLOAT_UNKNOWN) {
    uVar13 = DAT_0004a2e4;
LAB_00049fac:
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    fVar2 = (float)__aeabi_h2f((u16)rhs_real);
    cVar8 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)
            __aeabi_h2f((u16)rhs_imag);
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    fVar10 = ABS(lhs_imag);
    lhs_imag = (f16)((ushort)lhs_imag & 0x8000);
    if (fVar10 == FLOAT_UNKNOWN) {
      lhs_imag = (f16)((ushort)lhs_imag | 0x3c00);
    }
    lhs_real = (f16)((ushort)uVar13 & 0x7fff | (ushort)lhs_real & 0x8000);
    bVar12 = true;
    fVar10 = (f16)((ushort)rhs_real & 0x8000);
    if (!NAN(fVar2)) {
      fVar10 = rhs_real;
    }
    rhs_real = fVar10;
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    if (NAN((float)cVar8)) {
      rhs_imag = (f16)((ushort)rhs_imag & 0x8000);
    }
  }
  else {
                    /* Unresolved local var: u16 remove_sign@[???] */
    if (ABS(lhs_imag) == FLOAT_UNKNOWN) {
      uVar13 = DAT_0004a2e8;
      goto LAB_00049fac;
    }
    bVar12 = false;
  }
                    /* Unresolved local var: u16 remove_sign@[???] */
  if (ABS(rhs_real) == FLOAT_UNKNOWN) {
    uVar13 = DAT_0004a2e4;
LAB_0004a05c:
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
                    /* Unresolved local var: u16 remove_sign@[???] */
    fVar2 = (float)__aeabi_h2f((u16)lhs_real);
    fVar3 = (float)__aeabi_h2f((u16)lhs_imag);
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    fVar10 = ABS(rhs_imag);
    rhs_imag = (f16)((ushort)rhs_imag & 0x8000);
    if (fVar10 == FLOAT_UNKNOWN) {
      rhs_imag = (f16)((ushort)rhs_imag | 0x3c00);
    }
    rhs_real = (f16)((ushort)uVar13 & 0x7fff | (ushort)rhs_real & 0x8000);
    fVar10 = (f16)((ushort)lhs_real & 0x8000);
    if (!NAN(fVar2)) {
      fVar10 = lhs_real;
    }
    lhs_real = fVar10;
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    if (NAN(fVar3)) {
      lhs_imag = (f16)((ushort)lhs_imag & 0x8000);
    }
  }
  else {
                    /* Unresolved local var: u16 remove_sign@[???] */
    if (ABS(rhs_imag) == FLOAT_UNKNOWN) {
      uVar13 = DAT_0004a2e8;
      goto LAB_0004a05c;
    }
    if (!bVar12) {
      if ((a & 0x7fff) != 0x7c00) {
        uVar9 = (uint)((uVar1 & 0x7fff) == 0x7c00);
        bVar12 = uVar9 == 0;
        if (bVar12) {
          uVar9 = LZCOUNT((a_01 & 0x7fff) - 0x7c00);
        }
        if ((bVar12 && uVar9 >> 5 == 0) && ((a_00 & 0x7fff) != 0x7c00)) goto LAB_0004a2bc;
      }
      fVar2 = (float)__aeabi_h2f((u16)lhs_real);
      fVar3 = (float)__aeabi_h2f((u16)lhs_imag);
      fVar4 = (float)__aeabi_h2f((u16)rhs_real);
      fVar5 = (float)__aeabi_h2f((u16)rhs_imag);
      fVar10 = (f16)((ushort)lhs_imag & 0x8000);
      if (!NAN(fVar3)) {
        fVar10 = lhs_imag;
      }
      lhs_imag = fVar10;
      fVar10 = (f16)((ushort)rhs_real & 0x8000);
      if (!NAN(fVar4)) {
        fVar10 = rhs_real;
      }
      rhs_real = fVar10;
      fVar10 = (f16)((ushort)lhs_real & 0x8000);
      if (!NAN(fVar2)) {
        fVar10 = lhs_real;
      }
      lhs_real = fVar10;
      if (NAN(fVar5)) {
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
        rhs_imag = (f16)((ushort)rhs_imag & 0x8000);
      }
    }
  }
  puVar11 = auStack_6e;
  fVar3 = (float)__aeabi_h2f((u16)rhs_real);
  fVar4 = (float)__aeabi_h2f((u16)rhs_imag);
  fVar5 = (float)__aeabi_h2f((u16)lhs_imag);
  fVar6 = (float)__aeabi_h2f((u16)lhs_real);
  uVar1 = __aeabi_f2h((u32)(fVar5 * fVar4));
  fVar2 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar6 * fVar3));
  fVar7 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar7 - fVar2));
  fVar7 = (float)__aeabi_h2f(uVar1);
  fVar2 = DAT_0004a2ec;
  __aeabi_f2h((u32)(fVar7 * DAT_0004a2ec));
  uVar1 = __aeabi_f2h((u32)(fVar6 * fVar4));
  fVar4 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar5 * fVar3));
  fVar3 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar3 + fVar4));
  fVar3 = (float)__aeabi_h2f(uVar1);
  a_02 = __aeabi_f2h((u32)(fVar3 * fVar2));
  cVar8 = extraout_s0;
LAB_0004a2cc:
  *puVar11 = a_02;
  return cVar8;
}

