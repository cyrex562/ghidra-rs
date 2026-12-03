
/* WARNING: Removing unreachable block (ram,0x00058ae8) */

void __fixunshfei(u8 *r,usize bits,f16 a)

{
  u8 *puVar1;
  byte bVar2;
  uint uVar3;
  u128 *puVar4;
  float fVar5;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar6;
  uint uVar7;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  uint uVar8;
  f32 a_00;
  u64 uVar9;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar3 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar7 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar7 = (uVar7 + uVar3) - 1 & -uVar3;
  uVar3 = uVar7 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f16) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u11 int@[???] */
  switch(uVar3 >> 2) {
  case 0:
    goto switchD_00058a1c_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    fVar5 = (float)__aeabi_h2f((u16)a);
    *(uint *)r = (uint)(0.0 < fVar5) * (int)fVar5;
    return;
  case 2:
    __aeabi_h2f((u16)a);
    uVar9 = __aeabi_f2ulz(a_00);
    *(u64 *)r = uVar9;
    return;
  case 3:
    puVar4 = (u128 *)__aeabi_h2f((u16)a);
    puVar4 = __aeabi_fixunssfti(puVar4);
    *(u128 **)r = puVar4;
    *(undefined4 *)(r + 4) = extraout_r1_00;
    *(undefined4 *)(r + 8) = extraout_r2_00;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    puVar4 = (u128 *)__aeabi_h2f((u16)a);
    puVar4 = __aeabi_fixunssfti(puVar4);
    *(u128 **)r = puVar4;
    *(undefined4 *)(r + 4) = extraout_r1;
    *(undefined4 *)(r + 8) = extraout_r2;
    *(undefined4 *)(r + 0xc) = extraout_r3;
    return;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f16) result@[???]
                       Unresolved local var: u16 v@[???]
                       Unresolved local var: u10 m@[???]
                       Unresolved local var: u5 e@[???] */
    uVar8 = 0;
    if ((((ushort)a & 0x7fff) >> 10) - 1 < 0x1e) {
      uVar6 = (ushort)a >> 10 & 0x1f;
      uVar8 = uVar6;
      if (uVar6 < 0x1a) {
        uVar8 = 0x19;
      }
      uVar8 = uVar8 + 0x7fffffe7;
      if (0x19 < uVar6) {
                    /* Unresolved local var: u16 mantissa_mask@[???]
                       Unresolved local var: u16 repr@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 remove_sign@[???] */
        a = (f16)((ushort)a & 0x83ff | 0x6400);
      }
    }
    fVar5 = (float)__aeabi_h2f((u16)a);
    uVar6 = (uint)(0.0 < fVar5) * (int)fVar5;
    if ((uVar7 & 0xffff) == 0) {
      r = (byte *)0x1;
    }
    else {
      uVar7 = 0;
      do {
        puVar1 = r + uVar7;
        puVar1[0] = 0;
        puVar1[1] = 0;
        puVar1[2] = 0;
        puVar1[3] = 0;
        uVar7 = uVar7 + 4;
      } while (uVar3 != uVar7);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_reg5(r5)]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    bVar2 = (byte)((uVar6 << (uVar8 & 0xf)) >> 8);
    if ((uVar8 & 7) < 6) {
      if ((uVar8 & 7) != 5) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar2 = r[1] & (byte)(-2 << (uVar8 + 2 & 7)) | bVar2;
      }
    }
    else {
                    /* Unresolved local var: u4 tail_len@[???] */
      uVar3 = uVar8 + 3 & 7;
      r[2] = (r[2] >> uVar3) << uVar3 | (byte)(uVar6 >> (0xb - uVar3 & 0xff));
    }
    r[1] = bVar2;
    *r = *r & ~(byte)(-1 << (uVar8 & 0xff)) | (byte)(uVar6 << (uVar8 & 0xf));
switchD_00058a1c_caseD_0:
    return;
  }
}

