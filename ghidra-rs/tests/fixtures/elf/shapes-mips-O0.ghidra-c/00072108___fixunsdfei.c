
/* WARNING: Removing unreachable block (ram,0x000722ec) */

void __fixunsdfei(u8 *r,usize bits,f64 a)

{
  u128 *puVar1;
  undefined4 extraout_v1;
  undefined4 extraout_v1_00;
  uint uVar2;
  u128 *__return_storage_ptr__;
  u8 *puVar3;
  byte *pbVar4;
  int iVar5;
  byte bVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  u64 uVar11;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[DW_OP_breg5(a1): 0; DW_OP_constu:
                       18446744073709551608; DW_OP_and; DW_OP_stack_value] */
  if (bits == 0) {
    uVar9 = 1;
  }
  else {
    uVar10 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar9 = 8;
    if (uVar10 < 8) {
      uVar9 = uVar10;
    }
  }
  __return_storage_ptr__ = (u128 *)((bits & 0xfff8) >> 3);
  uVar10 = (int)__return_storage_ptr__ + uVar9 + ((bits & 7) != 0) + -1 & -uVar9;
  uVar9 = uVar10 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: u53 int@[???] */
  switch(uVar9 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: usize limbs_len@[???] */
    uVar9 = (int)((double)a - 2147483648.0) ^ 0x80000000;
    if ((double)a < 2147483648.0) {
      uVar9 = (int)(double)a;
    }
    *(uint *)r = uVar9;
    break;
  case 2:
    uVar11 = __fixunsdfdi(a);
    *(u64 *)r = uVar11;
    break;
  case 3:
    puVar1 = __fixunsdfti(__return_storage_ptr__,a);
    *(u128 **)(r + 8) = __return_storage_ptr__;
    *(undefined4 *)(r + 4) = extraout_v1_00;
    *(u128 **)r = puVar1;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    puVar1 = __fixunsdfti(__return_storage_ptr__,a);
    *(usize *)(r + 0xc) = bits;
    *(u128 **)(r + 8) = __return_storage_ptr__;
    *(undefined4 *)(r + 4) = extraout_v1;
    *(u128 **)r = puVar1;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
    uVar2 = (uint)((ulonglong)a >> 0x34);
    uVar8 = 0;
    if ((uVar2 - 1 & 0x7ff) < 0x7fe) {
      uVar2 = uVar2 & 0x7ff;
      uVar8 = 0x433;
      if (0x433 < uVar2) {
        uVar8 = uVar2;
      }
      uVar8 = uVar8 + 0x7ffffbcd & 0x7fffffff;
      if (0x433 < uVar2) {
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u64 remove_sign@[???] */
        a = (f64)((ulonglong)a & 0x800fffffffffffff | 0x4330000000000000);
      }
    }
    uVar11 = __fixunsdfdi(a);
    uVar2 = (uint)(uVar11 >> 0x20);
    if ((uVar10 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
    else {
      puVar3 = r;
      do {
        puVar3[0] = 0;
        puVar3[1] = 0;
        puVar3[2] = 0;
        puVar3[3] = 0;
        uVar9 = uVar9 - 4;
        puVar3 = puVar3 + 4;
      } while (uVar9 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_reg17(s1)]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u56 write_value@[???] */
    uVar10 = uVar8 & 7;
    pbVar4 = r + (uVar8 >> 3);
    iVar5 = (uint)uVar11 << uVar10;
    uVar9 = uVar2 << uVar10 | ((uint)uVar11 >> 1) >> (uVar10 ^ 0x1f);
    if ((int)(uVar8 << 0x1d) >> 0x1d < 0) {
                    /* Unresolved local var: u6 tail_len@[???] */
      uVar8 = uVar8 + 5 & 7;
      pbVar4[7] = pbVar4[7] & (byte)(-1 << uVar8) | (byte)(uVar2 >> (0x35 - uVar8 & 0x1f));
      bVar6 = (byte)((uVar9 & 0xffffff) >> 0x10);
      bVar7 = (byte)((uVar9 & 0xffffff) >> 8);
    }
    else {
      bVar6 = (byte)((uVar9 & 0xffffff) >> 0x10);
      bVar7 = (byte)((uVar9 & 0xffffff) >> 8);
      if (uVar10 != 3) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar6 = pbVar4[6] & (byte)(-2 << (uVar8 & 7 | 4)) | bVar6;
      }
    }
    pbVar4[6] = bVar6;
    pbVar4[5] = bVar7;
    pbVar4[4] = (byte)uVar9;
    pbVar4[3] = (byte)((uint)iVar5 >> 0x18);
    pbVar4[2] = (byte)((uint)iVar5 >> 0x10);
    pbVar4[1] = (byte)((uint)iVar5 >> 8);
    *pbVar4 = (byte)iVar5 | *pbVar4 & ~(byte)(-1 << uVar10);
  }
  return;
}

