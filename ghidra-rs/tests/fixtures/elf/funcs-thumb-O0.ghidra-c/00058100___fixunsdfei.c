
void __fixunsdfei(u8 *r,usize bits,f64 a)

{
  int iVar1;
  u8 *puVar2;
  byte bVar3;
  uint uVar4;
  u128 *puVar5;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar6;
  byte bVar7;
  uint uVar8;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  byte *pbVar9;
  uint uVar10;
  uint uVar11;
  u64 uVar12;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar4 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff;
    if (7 < uVar4) {
      uVar4 = 8;
    }
  }
  uVar8 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar11 = (uVar8 + uVar4) - 1 & -uVar4;
  uVar8 = uVar11 & 0xffff;
  uVar4 = uVar8 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u53 int@[???] */
  if (uVar4 < 5) {
    switch(uVar4) {
    case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
      *(uint *)r = (uint)(0.0 < (double)a) * (int)(longlong)(double)a;
      return;
    case 2:
      uVar12 = __aeabi_d2ulz();
      *(u64 *)r = uVar12;
      return;
    case 3:
      puVar5 = __aeabi_fixunsdfti((u128 *)(&switchD_00058190::switchdataD_00058194)[uVar4]);
      *(u128 **)r = puVar5;
      *(undefined4 *)(r + 4) = extraout_r1_00;
      *(undefined4 *)(r + 8) = extraout_r2_00;
      return;
    case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
      puVar5 = __aeabi_fixunsdfti((u128 *)(&switchD_00058190::switchdataD_00058194)[uVar4]);
      *(u128 **)r = puVar5;
      *(undefined4 *)(r + 4) = extraout_r1;
      *(undefined4 *)(r + 8) = extraout_r2;
      *(undefined4 *)(r + 0xc) = extraout_r3;
      return;
    }
  }
  else {
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
    uVar4 = (uint)((ulonglong)a >> 0x20);
    uVar10 = 0;
    if (((uVar4 & 0x7fffffff) >> 0x14) - 1 < 0x7fe) {
      uVar4 = uVar4 >> 0x14 & 0x7ff;
      if (uVar4 < 0x434) {
        uVar4 = 0x433;
      }
      uVar10 = uVar4 + 0x7ffffbcd & 0x7fffffff;
    }
    uVar12 = __aeabi_d2ulz();
    uVar6 = (uint)(uVar12 >> 0x20);
    uVar4 = (uint)uVar12;
    if ((uVar11 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      uVar11 = 0;
      do {
        puVar2 = r + uVar11;
        puVar2[0] = 0;
        puVar2[1] = 0;
        puVar2[2] = 0;
        puVar2[3] = 0;
        uVar11 = uVar11 + 4;
      } while (uVar8 != uVar11);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???] */
    uVar11 = uVar10 & 7;
    pbVar9 = r + (uVar10 >> 3);
    uVar8 = uVar6 << uVar11 | (uVar4 >> 1) >> (uVar11 ^ 0x1f);
    iVar1 = uVar4 << uVar11;
    if ((int)(uVar10 << 0x1d) >> 0x1d < 0) {
                    /* Unresolved local var: u6 tail_len@[???] */
      uVar10 = uVar10 + 5 & 7;
      pbVar9[7] = (pbVar9[7] >> uVar10) << uVar10 | (byte)(uVar6 >> (0x35 - uVar10 & 0x1f));
      bVar3 = (byte)((uVar8 & 0xffffff) >> 0x10);
      bVar7 = (byte)((uVar8 & 0xffffff) >> 8);
    }
    else {
      bVar3 = (byte)((uVar8 & 0xffffff) >> 0x10);
      bVar7 = (byte)((uVar8 & 0xffffff) >> 8);
      if (uVar11 != 3) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar3 = pbVar9[6] & (byte)(-2 << (uVar10 & 7 | 4)) | bVar3;
      }
    }
    pbVar9[6] = bVar3;
    pbVar9[5] = bVar7;
    pbVar9[4] = (byte)uVar8;
    pbVar9[3] = (byte)((uint)iVar1 >> 0x18);
    pbVar9[2] = (byte)((uint)iVar1 >> 0x10);
    pbVar9[1] = (byte)((uint)iVar1 >> 8);
    *pbVar9 = *pbVar9 & ~(byte)(-1 << uVar11) | (byte)(uVar4 << uVar11);
  }
  return;
}

