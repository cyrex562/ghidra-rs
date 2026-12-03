
void __fixunssfei(u8 *r,usize bits,f32 a)

{
  u8 *puVar1;
  byte bVar2;
  uint uVar3;
  u128 *puVar4;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar5;
  byte bVar6;
  uint uVar7;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  uint uVar8;
  byte *pbVar9;
  uint uVar10;
  u64 uVar11;
  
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
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u24 int@[???] */
  switch(uVar3 >> 2) {
  case 0:
    goto switchD_00058664_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    *(uint *)r = (uint)(0.0 < (float)a) * (int)(float)a;
    return;
  case 2:
    uVar11 = __aeabi_f2ulz(a);
    *(u64 *)r = uVar11;
    return;
  case 3:
    puVar4 = __aeabi_fixunssfti((u128 *)&switchD_00058664::switchdataD_00058668);
    *(u128 **)r = puVar4;
    *(undefined4 *)(r + 4) = extraout_r1_00;
    *(undefined4 *)(r + 8) = extraout_r2_00;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    puVar4 = __aeabi_fixunssfti((u128 *)&switchD_00058664::switchdataD_00058668);
    *(u128 **)r = puVar4;
    *(undefined4 *)(r + 4) = extraout_r1;
    *(undefined4 *)(r + 8) = extraout_r2;
    *(undefined4 *)(r + 0xc) = extraout_r3;
    return;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???] */
    uVar10 = 0;
    if (((uint)a >> 0x17 & 0xff) - 1 < 0xfe) {
      uVar5 = (uint)a >> 0x17 & 0xff;
      uVar10 = uVar5;
      if (uVar5 < 0x97) {
        uVar10 = 0x96;
      }
      uVar10 = uVar10 + 0x7fffff6a & 0x7fffffff;
      if (0x96 < uVar5) {
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[DW_OP_breg14(lr): 0; DW_OP_constu:
                       1056964608; DW_OP_or; DW_OP_stack_value] */
        a = (f32)((uint)a & 0x807fffff | 0x4b000000);
      }
    }
    uVar5 = (uint)(0.0 < (float)a) * (int)(float)a;
    if ((uVar7 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      uVar7 = 0;
      uVar8 = 0;
      do {
        puVar1 = r + uVar8;
        puVar1[0] = 0;
        puVar1[1] = 0;
        puVar1[2] = 0;
        puVar1[3] = 0;
        uVar8 = uVar8 + 4;
      } while (uVar3 != uVar8);
    }
    bVar6 = (byte)uVar7;
                    /* Unresolved local var: u8 head@[???]
                       Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???] */
    pbVar9 = r + (uVar10 >> 3);
    uVar10 = uVar10 & 7;
                    /* Unresolved local var: u5 tail_len@[???] */
    if (uVar10 != 0) {
      bVar6 = pbVar9[3];
    }
    bVar2 = (byte)(-1 << uVar10);
    if (uVar10 != 0) {
      pbVar9[3] = bVar6 & bVar2 | (byte)(uVar5 >> (0x18 - uVar10 & 0xff));
    }
    *pbVar9 = *pbVar9 & ~bVar2 | (byte)(uVar5 << uVar10);
    pbVar9[2] = (byte)((uVar5 << uVar10) >> 0x10);
    pbVar9[1] = (byte)((uVar5 << uVar10) >> 8);
switchD_00058664_caseD_0:
    return;
  }
}

