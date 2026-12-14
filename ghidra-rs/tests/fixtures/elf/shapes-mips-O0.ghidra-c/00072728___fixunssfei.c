
/* WARNING: Removing unreachable block (ram,0x000728ec) */

void __fixunssfei(u8 *r,usize bits,f32 a)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  u128 *puVar5;
  byte *pbVar6;
  undefined4 extraout_v1;
  undefined4 extraout_v1_00;
  uint uVar7;
  uint uVar8;
  u8 *puVar9;
  u64 uVar10;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[DW_OP_breg5(a1): 0; DW_OP_constu:
                       18446744073709551608; DW_OP_and; DW_OP_stack_value] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar8 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar4 = 8;
    if (uVar8 < 8) {
      uVar4 = uVar8;
    }
  }
  uVar8 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar4) - 1 & -uVar4;
  uVar4 = uVar8 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u24 int@[???] */
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: usize limbs_len@[???] */
    uVar4 = (int)((float)a - 2.1474836e+09) ^ 0x80000000;
    if ((float)a < 2.1474836e+09) {
      uVar4 = (int)(float)a;
    }
    *(uint *)r = uVar4;
    break;
  case 2:
    uVar10 = __fixunssfdi(a);
    *(u64 *)r = uVar10;
    break;
  case 3:
    puVar5 = __fixunssfti(a);
    *(uint *)(r + 8) = uVar8;
    *(undefined4 *)(r + 4) = extraout_v1_00;
    *(u128 **)r = puVar5;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    puVar5 = __fixunssfti(a);
    *(usize *)(r + 0xc) = bits;
    *(uint *)(r + 8) = uVar8;
    *(undefined4 *)(r + 4) = extraout_v1;
    *(u128 **)r = puVar5;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
    uVar7 = 0;
    if ((((uint)a >> 0x17) - 1 & 0xff) < 0xfe) {
      uVar2 = (uint)a >> 0x17 & 0xff;
      uVar7 = 0x96;
      if (0x96 < uVar2) {
        uVar7 = uVar2;
      }
      uVar7 = uVar7 + 0x7fffff6a & 0x7fffffff;
      if (0x96 < uVar2) {
                    /* Unresolved local var: u32 mantissa_mask@[???]
                       Unresolved local var: u32 repr@[DW_OP_breg5(a1): 0; DW_OP_constu: 1056964608;
                       DW_OP_or; DW_OP_stack_value]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 remove_sign@[???] */
        a = (f32)((uint)a & 0x807fffff | 0x4b000000);
      }
    }
    if ((uVar8 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      puVar9 = r;
      do {
        puVar9[0] = 0;
        puVar9[1] = 0;
        puVar9[2] = 0;
        puVar9[3] = 0;
        uVar4 = uVar4 - 4;
        puVar9 = puVar9 + 4;
      } while (uVar4 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u24 write_value@[???] */
    uVar4 = uVar7 & 7;
    pbVar6 = r + (uVar7 >> 3);
    bVar1 = (byte)(-1 << uVar4);
    if (uVar4 != 0) {
                    /* Unresolved local var: u5 tail_len@[DW_OP_reg6(a2)] */
      pbVar6[3] = pbVar6[3] & bVar1 | (byte)((uint)(int)(float)a >> (0x18 - uVar4 & 0x1f));
    }
    iVar3 = (int)(float)a << uVar4;
    pbVar6[2] = (byte)((uint)iVar3 >> 0x10);
    pbVar6[1] = (byte)((uint)iVar3 >> 8);
    *pbVar6 = *pbVar6 & ~bVar1 | (byte)iVar3;
  }
  return;
}

