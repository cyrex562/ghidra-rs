
void __fixdfei(u8 *r,usize bits,f64 a)

{
  int iVar1;
  uint uVar2;
  i128 *piVar3;
  undefined4 extraout_v1;
  undefined4 extraout_v1_00;
  uint uVar4;
  i128 *__return_storage_ptr__;
  byte *pbVar5;
  int iVar6;
  uint uVar7;
  i32 n;
  u8 *puVar8;
  byte bVar9;
  byte bVar10;
  uint uVar11;
  uint uVar12;
  i64 iVar13;
  
                    /* Unresolved local var: u16 byte_size@[???] */
  uVar2 = (uint)((ulonglong)a >> 0x20);
  n = SUB84(a,0);
                    /* Unresolved local var: u16 previous_aligned@[DW_OP_breg5(a1): 0; DW_OP_constu:
                       18446744073709551608; DW_OP_and; DW_OP_stack_value] */
  if (bits == 0) {
    uVar11 = 1;
  }
  else {
    uVar12 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar11 = 8;
    if (uVar12 < 8) {
      uVar11 = uVar12;
    }
  }
  __return_storage_ptr__ = (i128 *)((bits & 0xfff8) >> 3);
  uVar11 = (int)__return_storage_ptr__ + uVar11 + ((bits & 7) != 0) + -1 & -uVar11 & 0xffff;
  uVar12 = uVar11 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f64) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i54 int@[???] */
  switch(uVar12) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    *(int *)r = (int)(double)a;
    break;
  case 2:
    iVar13 = __fixdfdi(a);
    *(i64 *)r = iVar13;
    break;
  case 3:
    piVar3 = __fixdfti(__return_storage_ptr__,a);
    *(i128 **)(r + 8) = __return_storage_ptr__;
    *(undefined4 *)(r + 4) = extraout_v1_00;
    *(i128 **)r = piVar3;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    piVar3 = __fixdfti(__return_storage_ptr__,a);
    *(usize *)(r + 0xc) = bits;
    *(i128 **)(r + 8) = __return_storage_ptr__;
    *(undefined4 *)(r + 4) = extraout_v1;
    *(i128 **)r = piVar3;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
    uVar4 = (uVar2 & 0x7fffffff) >> 0x14;
    if (uVar4 == 0x7ff) {
      iVar6 = 0;
    }
    else if (uVar4 == 0) {
      if (n == 0 && ((ulonglong)a & 0xfffff00000000) == 0) {
        iVar6 = 0;
      }
      else {
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
        iVar1 = (int)((ulonglong)((longlong)a << 0xc) >> 0x20);
        iVar6 = LZCOUNT((int)((longlong)a << 0xc)) + 0x20;
        if (iVar1 != 0) {
          iVar6 = LZCOUNT(iVar1);
        }
        iVar6 = -0x3fe - iVar6;
        n = 0x3fe00000;
                    /* Unresolved local var: bool is_shl@[???] */
      }
    }
    else {
      iVar6 = (uVar2 >> 0x14 & 0x7ff) - 0x3fe;
    }
    uVar2 = iVar6 - ((iVar6 == uVar11 << 3) + 0x35);
    if ((int)uVar2 < 1) {
      uVar2 = 0;
    }
    else {
      a = ldexp__func_29(a,n);
    }
    iVar13 = __fixdfdi(a);
    uVar4 = (uint)((ulonglong)iVar13 >> 0x20);
                    /* Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    uVar7 = uVar2 >> 5;
    iVar6 = (int)uVar4 >> 0x15;
    if (uVar7 != 0) {
      iVar1 = uVar7 << 2;
      puVar8 = r;
      do {
        puVar8[0] = 0;
        puVar8[1] = 0;
        puVar8[2] = 0;
        puVar8[3] = 0;
        iVar1 = iVar1 + -4;
        puVar8 = puVar8 + 4;
      } while (iVar1 != 0);
    }
    *(int *)(r + uVar7 * 4) = iVar6 << (uVar2 & 0x1f);
    if (uVar12 != uVar7 + 1) {
      puVar8 = r + (uVar7 + 1) * 4;
      iVar1 = uVar12 * 4 + uVar7 * -4 + -4;
      do {
        *(int *)puVar8 = iVar6;
        iVar1 = iVar1 + -4;
        puVar8 = puVar8 + 4;
      } while (iVar1 != 0);
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u56 write_value@[???] */
    uVar12 = uVar2 & 7;
    uVar4 = uVar4 & 0x3fffff;
    if (uVar11 == 0) {
      r = (u8 *)0x1;
    }
    pbVar5 = r + (uVar2 >> 3);
    uVar11 = uVar4 << uVar12 | ((uint)iVar13 >> 1) >> (uVar12 ^ 0x1f);
    iVar6 = (uint)iVar13 << uVar12;
    if (uVar12 < 3) {
      bVar9 = (byte)((uVar11 & 0xffffff) >> 0x10);
      bVar10 = (byte)((uVar11 & 0xffffff) >> 8);
      if (uVar12 != 2) {
                    /* Unresolved local var: u8 tail@[???] */
        bVar9 = pbVar5[6] & (byte)(-2 << (uVar2 + 5 & 7)) | bVar9;
      }
    }
    else {
                    /* Unresolved local var: u6 tail_len@[???] */
      uVar2 = uVar2 + 6 & 7;
      pbVar5[7] = pbVar5[7] & (byte)(-1 << uVar2) | (byte)(uVar4 >> (0x36 - uVar2 & 0x1f));
      bVar9 = (byte)((uVar11 & 0xffffff) >> 0x10);
      bVar10 = (byte)((uVar11 & 0xffffff) >> 8);
    }
    pbVar5[6] = bVar9;
    pbVar5[5] = bVar10;
    pbVar5[4] = (byte)uVar11;
    pbVar5[3] = (byte)((uint)iVar6 >> 0x18);
    pbVar5[2] = (byte)((uint)iVar6 >> 0x10);
    pbVar5[1] = (byte)((uint)iVar6 >> 8);
    *pbVar5 = (byte)iVar6 | *pbVar5 & ~(byte)(-1 << uVar12);
  }
  return;
}

