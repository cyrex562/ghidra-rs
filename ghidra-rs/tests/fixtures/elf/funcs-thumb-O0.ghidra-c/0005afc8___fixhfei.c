
void __fixhfei(u8 *r,usize bits,f16 a)

{
  byte bVar1;
  uint uVar2;
  i128 *piVar3;
  i32 n;
  float fVar4;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar5;
  uint uVar6;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  int iVar7;
  int iVar8;
  undefined4 extraout_r3;
  uint uVar9;
  u8 *puVar10;
  uint uVar11;
  undefined2 in_register_00000302;
  f32 a_00;
  f16 fVar12;
  i64 iVar13;
  
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar11 = CONCAT22(in_register_00000302,a);
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar2 = 1;
  }
  else {
    uVar2 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar2) {
      uVar2 = 8;
    }
  }
  uVar6 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar2 = (uVar6 + uVar2) - 1 & -uVar2;
  uVar6 = uVar2 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i12 int@[???] */
  switch(uVar6 >> 2) {
  case 0:
    goto switchD_0005b058_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar4 = (float)__aeabi_h2f((u16)a);
    *(int *)r = (int)fVar4;
    return;
  case 2:
    __aeabi_h2f((u16)a);
    iVar13 = __aeabi_f2lz(a_00);
    *(i64 *)r = iVar13;
    return;
  case 3:
    piVar3 = (i128 *)__aeabi_h2f((u16)a);
    piVar3 = __aeabi_fixsfti(piVar3);
    *(i128 **)r = piVar3;
    *(undefined4 *)(r + 4) = extraout_r1_00;
    *(undefined4 *)(r + 8) = extraout_r2_00;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    piVar3 = (i128 *)__aeabi_h2f((u16)a);
    piVar3 = __aeabi_fixsfti(piVar3);
    *(i128 **)r = piVar3;
    *(undefined4 *)(r + 4) = extraout_r1;
    *(undefined4 *)(r + 8) = extraout_r2;
    *(undefined4 *)(r + 0xc) = extraout_r3;
    return;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[???]
                       Unresolved local var: u5 e@[???] */
    iVar7 = 0;
    uVar9 = ((ushort)a & 0x7fff) >> 10;
    uVar5 = uVar11;
    if (uVar9 != 0x1f) {
      if (uVar9 == 0) {
        if (((ushort)a & 0x3ff) != 0) {
                    /* Unresolved local var: u4 offset@[???]
                       Unresolved local var: u4 shift@[???] */
          uVar9 = LZCOUNT(uVar11 << 0x16);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u4 abs_shift_amt@[DW_OP_reg3(r3)] */
          uVar5 = uVar11 & 0xffff8000;
          if ((uVar9 & 0xf) < 9) {
            uVar5 = uVar5 | uVar11 << (uVar9 + 1 & 0xf) & 0x3ff;
          }
          uVar5 = uVar5 | 0x3800;
          iVar7 = -0xe - uVar9;
        }
      }
      else {
        uVar5 = uVar11 & 0xffff83ff | 0x3800;
        iVar7 = ((ushort)a >> 10 & 0x1f) - 0xe;
      }
    }
    n = 0xb;
    if (iVar7 == uVar6 * 8) {
      n = 0xc;
    }
    uVar9 = iVar7 - n;
    if (0 < (int)uVar9) {
      uVar11 = uVar5;
    }
    fVar12 = (f16)uVar11;
    uVar11 = uVar9 & ~((int)uVar9 >> 0x1f);
    if (0 < (int)uVar9) {
      fVar12 = ldexp__func_96(n,fVar12);
      fVar12 = SUB42((float)fVar12,0);
    }
    fVar4 = (float)__aeabi_h2f((u16)fVar12);
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    iVar7 = (int)fVar4 >> 0xb;
    *(int *)r = iVar7 << (uVar11 & 0xff);
    if (uVar6 != 4) {
      iVar8 = uVar6 - 4;
      puVar10 = r;
      do {
        puVar10 = puVar10 + 4;
        *(int *)puVar10 = iVar7;
        iVar8 = iVar8 + -4;
      } while (iVar8 != 0);
    }
    if ((uVar2 & 0xffff) == 0) {
      r = (byte *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    uVar2 = (int)fVar4 & 0xfff;
    bVar1 = (byte)((uVar2 << (uVar11 & 0xff)) >> 8);
    if ((int)uVar9 < 5) {
                    /* Unresolved local var: u3 tail_len@[???]
                       Unresolved local var: u8 tail@[???] */
      if (-1 < (int)(uVar11 << 0x1d) >> 0x1d) {
        bVar1 = r[1] & (byte)(-2 << (uVar11 + 3 & 7)) | bVar1;
      }
    }
    else {
                    /* Unresolved local var: u4 tail_len@[???] */
      uVar6 = uVar11 & 3;
      r[2] = (r[2] >> uVar6) << uVar6 | (byte)(uVar2 >> (0xc - uVar6 & 0xff));
    }
    r[1] = bVar1;
    *r = *r & ~(byte)(-1 << (uVar11 & 0xff)) | (byte)(uVar2 << (uVar11 & 0xff));
switchD_0005b058_caseD_0:
    return;
  }
}

