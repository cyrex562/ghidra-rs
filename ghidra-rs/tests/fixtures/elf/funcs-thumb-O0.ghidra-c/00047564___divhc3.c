
compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi
__divhc3(f16 lhs_real,f16 lhs_imag,f16 rhs_real,f16 rhs_imag)

{
  u16 uVar1;
  f16 fVar2;
  u16 uVar3;
  u16 uVar4;
  u16 uVar5;
  f32 fVar6;
  f32 x;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  float fVar12;
  float fVar13;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi cVar14;
  float fVar15;
  float fVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  int iVar20;
  u16 *puVar21;
  compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi extraout_s0;
  f16 fVar22;
  u16 auStack_66 [7];
  
  fVar16 = (float)(uint)(ushort)rhs_imag;
  fVar15 = (float)(uint)(ushort)rhs_real;
                    /* Unresolved local var: f16 c@[???]
                       Unresolved local var: f16 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???] */
  fVar6 = (f32)__aeabi_h2f((u16)ABS(rhs_imag));
  x = (f32)__aeabi_h2f((u16)ABS(rhs_real));
  fVar6 = fmaxf(x,fVar6);
  uVar1 = __aeabi_f2h((u32)fVar6);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar17 = (uint)(uVar1 >> 10);
  if (uVar17 == 0x1f) {
    iVar20 = 0x7fffffff;
    if (0x7c00 < uVar1) {
      iVar20 = -0x80000000;
    }
    uVar17 = iVar20 + 0x80000001;
joined_r0x00047634:
    iVar18 = 0;
    if (1 < uVar17) {
      fVar2 = ldexp__func_96(-iVar20,rhs_real);
      fVar15 = (float)fVar2;
      fVar2 = ldexp__func_96(-iVar20,rhs_imag);
      fVar16 = (float)fVar2;
      iVar18 = iVar20;
    }
  }
  else {
    if (uVar17 != 0) {
      iVar20 = uVar17 - 0xf;
      uVar17 = uVar17 + 0x7ffffff2;
      goto joined_r0x00047634;
    }
    if (uVar1 != 0) {
      iVar20 = -LZCOUNT((uint)uVar1 << 0x10) + -9;
      uVar17 = -LZCOUNT((uint)uVar1 << 0x10) + 0x7ffffff8;
      goto joined_r0x00047634;
    }
    iVar18 = 0;
    iVar20 = -0x80000000;
  }
  uVar4 = SUB42(fVar15,0);
  fVar7 = (float)__aeabi_h2f(uVar4);
  uVar5 = SUB42(fVar16,0);
  fVar8 = (float)__aeabi_h2f(uVar5);
  fVar9 = (float)__aeabi_h2f((u16)lhs_imag);
  fVar10 = (float)__aeabi_h2f((u16)lhs_real);
  uVar1 = __aeabi_f2h((u32)(fVar9 * fVar8));
  fVar11 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar10 * fVar7));
  fVar12 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar12 + fVar11));
  fVar11 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar8 * fVar8));
  fVar12 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar7 * fVar7));
  fVar13 = (float)__aeabi_h2f(uVar1);
  uVar1 = __aeabi_f2h((u32)(fVar13 + fVar12));
  fVar12 = (float)__aeabi_h2f(uVar1);
  fVar2 = (f16)__aeabi_f2h((u32)(fVar11 / fVar12));
  fVar22 = ldexp__func_96(-iVar18,fVar2);
  uVar3 = __aeabi_f2h((u32)(fVar10 * fVar8));
  fVar8 = (float)__aeabi_h2f(uVar3);
  uVar3 = __aeabi_f2h((u32)(fVar9 * fVar7));
  fVar7 = (float)__aeabi_h2f(uVar3);
  uVar3 = __aeabi_f2h((u32)(fVar7 - fVar8));
  fVar7 = (float)__aeabi_h2f(uVar3);
  fVar2 = (f16)__aeabi_f2h((u32)(fVar7 / fVar12));
  fVar2 = ldexp__func_96(-iVar18,fVar2);
  uVar3 = SUB42((float)fVar2,0);
  cVar14 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)
           __aeabi_h2f(SUB42((float)fVar22,0));
  if ((!NAN((float)cVar14)) ||
     (cVar14 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)__aeabi_h2f(uVar3),
     !NAN((float)cVar14))) goto LAB_00047990;
                    /* Unresolved local var: f16 zero@[???]
                       Unresolved local var: f16 one@[???] */
  cVar14 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)__aeabi_h2f(uVar1);
  if (((float)cVar14 != 0.0) ||
     ((fVar7 = (float)__aeabi_h2f((u16)lhs_real), NAN(fVar7) &&
      (cVar14 = (compiler_rt_complexAbi_f16_compiler_rt_hardFloatAbi_f16___Abi)
                __aeabi_h2f((u16)lhs_imag), NAN((float)cVar14))))) {
                    /* Unresolved local var: u16 remove_sign@[???] */
    uVar17 = (ushort)lhs_real & 0x7fff;
    uVar19 = (ushort)lhs_imag & 0x7fff;
                    /* Unresolved local var: u16 remove_sign@[???] */
                    /* Unresolved local var: u16 remove_sign@[???] */
    if (((uVar17 != 0x7c00) && (uVar19 != 0x7c00)) ||
       ((0x1e < ((uint)fVar15 & 0x7fff) >> 10 || (0x1e < ((uint)fVar16 & 0x7fff) >> 10)))) {
      if (iVar20 == 0x7fffffff) {
        uVar17 = ((ushort)lhs_real & 0x7fff) >> 10;
        if (uVar17 < 0x1f) {
          uVar17 = ((ushort)lhs_imag & 0x7fff) >> 10;
        }
        if (uVar17 < 0x1f) {
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
          uVar4 = uVar4 & 0x8000;
                    /* Unresolved local var: u16 remove_sign@[???] */
          if (((uint)fVar15 & 0x7fff) == 0x7c00) {
            uVar4 = uVar4 | 0x3c00;
          }
          puVar21 = auStack_66 + 4;
          fVar15 = (float)__aeabi_h2f(uVar4);
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
          uVar5 = uVar5 & 0x8000;
                    /* Unresolved local var: u16 remove_sign@[???] */
          if (((uint)fVar16 & 0x7fff) == 0x7c00) {
            uVar5 = uVar5 | 0x3c00;
          }
          fVar7 = (float)__aeabi_h2f(uVar5);
          fVar8 = (float)__aeabi_h2f((u16)lhs_imag);
          fVar9 = (float)__aeabi_h2f((u16)lhs_real);
          uVar1 = __aeabi_f2h((u32)(fVar8 * fVar7));
          fVar16 = (float)__aeabi_h2f(uVar1);
          uVar1 = __aeabi_f2h((u32)(fVar9 * fVar15));
          fVar10 = (float)__aeabi_h2f(uVar1);
          uVar1 = __aeabi_f2h((u32)(fVar10 + fVar16));
          fVar10 = (float)__aeabi_h2f(uVar1);
          fVar16 = DAT_00047b18;
          uVar1 = __aeabi_f2h((u32)(fVar10 * DAT_00047b18));
          uVar3 = __aeabi_f2h((u32)(fVar9 * fVar7));
          fVar7 = (float)__aeabi_h2f(uVar3);
          uVar3 = __aeabi_f2h((u32)(fVar8 * fVar15));
          fVar15 = (float)__aeabi_h2f(uVar3);
          uVar3 = __aeabi_f2h((u32)(fVar15 - fVar7));
          fVar15 = (float)__aeabi_h2f(uVar3);
          auStack_66[3] = uVar1;
          goto LAB_00047aec;
        }
      }
LAB_00047990:
      puVar21 = auStack_66 + 6;
      goto LAB_00047afc;
    }
    uVar1 = (ushort)lhs_real & 0x8000;
    if (uVar17 == 0x7c00) {
      uVar1 = uVar1 | 0x3c00;
    }
    puVar21 = auStack_66 + 2;
    fVar15 = (float)__aeabi_h2f(uVar1);
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    uVar1 = (ushort)lhs_imag & 0x8000;
    if (uVar19 == 0x7c00) {
      uVar1 = uVar1 | 0x3c00;
    }
    fVar7 = (float)__aeabi_h2f(uVar1);
    fVar8 = (float)__aeabi_h2f(uVar5);
    fVar9 = (float)__aeabi_h2f(uVar4);
    uVar1 = __aeabi_f2h((u32)(fVar7 * fVar8));
    fVar16 = (float)__aeabi_h2f(uVar1);
    uVar1 = __aeabi_f2h((u32)(fVar15 * fVar9));
    fVar10 = (float)__aeabi_h2f(uVar1);
    uVar1 = __aeabi_f2h((u32)(fVar10 - fVar16));
    fVar10 = (float)__aeabi_h2f(uVar1);
    fVar16 = DAT_00047b1c;
    uVar1 = __aeabi_f2h((u32)(fVar10 * DAT_00047b1c));
    uVar3 = __aeabi_f2h((u32)(fVar15 * fVar8));
    fVar15 = (float)__aeabi_h2f(uVar3);
    uVar3 = __aeabi_f2h((u32)(fVar7 * fVar9));
    fVar7 = (float)__aeabi_h2f(uVar3);
    uVar3 = __aeabi_f2h((u32)(fVar7 - fVar15));
    fVar15 = (float)__aeabi_h2f(uVar3);
    auStack_66[1] = uVar1;
LAB_00047aec:
    fVar15 = fVar15 * fVar16;
  }
  else {
    puVar21 = auStack_66;
    fVar15 = (float)__aeabi_h2f((u16)lhs_real);
                    /* Unresolved local var: u16 sign_bit_mask@[???] */
    fVar16 = (float)__aeabi_h2f(uVar4 & 0xfc00 | 0x7c00);
    __aeabi_f2h((u32)(fVar15 * fVar16));
    fVar15 = (float)__aeabi_h2f((u16)lhs_imag);
    fVar15 = fVar15 * fVar16;
  }
  uVar3 = __aeabi_f2h((u32)fVar15);
  cVar14 = extraout_s0;
LAB_00047afc:
  *puVar21 = uVar3;
  return cVar14;
}

