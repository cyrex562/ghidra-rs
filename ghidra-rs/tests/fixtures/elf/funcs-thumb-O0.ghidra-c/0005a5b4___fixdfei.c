
void __fixdfei(u8 *r,usize bits,f64 a)

{
  uint uVar1;
  i128 *piVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  i32 n;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  uint uVar9;
  undefined4 extraout_r3;
  uint uVar10;
  u8 *puVar11;
  byte bVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  byte *pbVar16;
  i64 iVar17;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar1 = 1;
  }
  else {
    uVar1 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar1) {
      uVar1 = 8;
    }
  }
  uVar8 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar15 = (uVar8 + uVar1) - 1 & -uVar1;
  uVar8 = uVar15 & 0xffff;
  uVar1 = uVar8 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i54 int@[???] */
  switch(uVar1) {
  case 0:
    goto switchD_0005a648_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    *(int *)r = (int)(longlong)(double)a;
    return;
  case 2:
    iVar17 = __aeabi_d2lz();
    *(i64 *)r = iVar17;
    return;
  case 3:
    piVar2 = __aeabi_fixdfti((i128 *)&switchD_0005a648::switchdataD_0005a64c);
    *(i128 **)r = piVar2;
    *(undefined4 *)(r + 4) = extraout_r1_00;
    *(undefined4 *)(r + 8) = extraout_r2_00;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    piVar2 = __aeabi_fixdfti((i128 *)&switchD_0005a648::switchdataD_0005a64c);
    *(i128 **)r = piVar2;
    *(undefined4 *)(r + 4) = extraout_r1;
    *(undefined4 *)(r + 8) = extraout_r2;
    *(undefined4 *)(r + 0xc) = extraout_r3;
    return;
  }
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  uVar9 = (uint)((ulonglong)a >> 0x20);
  uVar6 = SUB84(a,0);
  uVar3 = (uVar9 & 0x7fffffff) >> 0x14;
  if (uVar3 == 0x7ff) {
LAB_0005a734:
    iVar4 = 0;
  }
  else {
    if (uVar3 == 0) {
      if (uVar6 == 0 && ((ulonglong)a & 0xfffff00000000) == 0) goto LAB_0005a734;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
      iVar4 = (int)((ulonglong)((longlong)a << 0xc) >> 0x20);
      uVar13 = LZCOUNT((int)((longlong)a << 0xc)) + 0x20;
      if (iVar4 != 0) {
        uVar13 = LZCOUNT(iVar4);
      }
                    /* Unresolved local var: bool is_shl@[???] */
      uVar10 = uVar13 - 0x1f;
      uVar5 = uVar6 >> (0x1f - uVar13 & 0xff) | uVar9 << uVar13 + 1;
      uVar3 = uVar9 & 0x80000000;
      if (-1 < (int)uVar10) {
        uVar5 = uVar6 << (uVar10 & 0xff);
      }
      uVar6 = uVar6 << uVar13 + 1;
      if (-1 < (int)uVar10) {
        uVar6 = 0;
      }
      if ((uVar13 & 0x3f) < 0x33) {
        uVar3 = uVar3 | uVar5 & 0xfffff;
      }
      else {
        uVar6 = 0;
      }
      uVar9 = 0xfffffc02;
    }
    else {
      uVar13 = 0x3fe;
      uVar3 = uVar9 & 0x800fffff;
      uVar9 = uVar9 >> 0x14 & 0x7ff;
    }
    a = (f64)(CONCAT44(uVar3,uVar6) | 0x3fe0000000000000);
    iVar4 = uVar9 - uVar13;
  }
  n = 0x35;
  if (iVar4 == uVar8 * 8) {
    n = 0x36;
  }
  uVar8 = iVar4 - n;
  uVar6 = uVar8 & ~((int)uVar8 >> 0x1f);
  if (0 < (int)uVar8) {
    ldexp__func_38((f64)(((ulonglong)a & 0xffffffff00000000) + ((ulonglong)a & 0xffffffff)),n);
  }
  iVar17 = __aeabi_d2lz();
  uVar9 = (uint)((ulonglong)iVar17 >> 0x20);
  uVar3 = (uint)iVar17;
                    /* Unresolved local var: usize exponent_limb@[???] */
  uVar8 = uVar6 >> 5;
  iVar4 = (int)uVar9 >> 0x15;
  if (uVar8 != 0) {
    iVar14 = uVar8 << 2;
    puVar11 = r;
    do {
      puVar11[0] = 0;
      puVar11[1] = 0;
      puVar11[2] = 0;
      puVar11[3] = 0;
      iVar14 = iVar14 + -4;
      puVar11 = puVar11 + 4;
    } while (iVar14 != 0);
  }
  *(int *)(r + uVar8 * 4) = iVar4 << (uVar6 & 0x1f);
  if (uVar1 != uVar8 + 1) {
    iVar14 = uVar1 * 4 + uVar8 * -4 + -4;
    puVar11 = r + (uVar8 + 1) * 4;
    do {
      *(int *)puVar11 = iVar4;
      iVar14 = iVar14 + -4;
      puVar11 = puVar11 + 4;
    } while (iVar14 != 0);
  }
                    /* Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u8 head@[???] */
  uVar1 = uVar6 & 7;
  uVar9 = uVar9 & 0x3fffff;
  if ((uVar15 & 0xffff) == 0) {
    r = (u8 *)0x1;
  }
  pbVar16 = r + (uVar6 >> 3);
  uVar8 = uVar9 << uVar1 | (uVar3 >> 1) >> (uVar1 ^ 0x1f);
  iVar4 = uVar3 << uVar1;
  if (uVar1 < 3) {
    bVar12 = (byte)((uVar8 & 0xffffff) >> 0x10);
    bVar7 = (byte)((uVar8 & 0xffffff) >> 8);
    if (uVar1 != 2) {
                    /* Unresolved local var: u8 tail@[???] */
      bVar12 = pbVar16[6] & (byte)(-2 << (uVar6 + 5 & 7)) | bVar12;
    }
  }
  else {
                    /* Unresolved local var: u6 tail_len@[???] */
    uVar15 = uVar6 + 6 & 7;
    bVar12 = (byte)((uVar8 & 0xffffff) >> 0x10);
    pbVar16[7] = (pbVar16[7] >> uVar15) << uVar15 | (byte)(uVar9 >> (0x36 - uVar15 & 0x1f));
    bVar7 = (byte)((uVar8 & 0xffffff) >> 8);
  }
  pbVar16[6] = bVar12;
  pbVar16[5] = bVar7;
  pbVar16[4] = (byte)uVar8;
  pbVar16[3] = (byte)((uint)iVar4 >> 0x18);
  pbVar16[2] = (byte)((uint)iVar4 >> 0x10);
  pbVar16[1] = (byte)((uint)iVar4 >> 8);
  *pbVar16 = *pbVar16 & ~(byte)(-1 << uVar1) | (byte)(uVar3 << uVar1);
switchD_0005a648_caseD_0:
  return;
}

