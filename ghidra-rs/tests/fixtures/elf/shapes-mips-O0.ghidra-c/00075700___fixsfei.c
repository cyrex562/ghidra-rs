
void __fixsfei(u8 *r,usize bits,f32 a)

{
  i128 *piVar1;
  int iVar2;
  undefined4 extraout_v1;
  undefined4 extraout_v1_00;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  u8 *puVar7;
  uint uVar8;
  i64 iVar9;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[DW_OP_breg5(a1): 0; DW_OP_constu:
                       18446744073709551608; DW_OP_and; DW_OP_stack_value] */
  if (bits == 0) {
    uVar8 = 1;
  }
  else {
    uVar4 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar8 = 8;
    if (uVar4 < 8) {
      uVar8 = uVar4;
    }
  }
  uVar4 = (bits & 0xfff8) >> 3;
  uVar8 = (uVar4 + ((bits & 7) != 0) + uVar8) - 1 & -uVar8 & 0xffff;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i25 int@[???] */
  switch(uVar8 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    *(int *)r = (int)(float)a;
    break;
  case 2:
    iVar9 = __fixsfdi(a);
    *(i64 *)r = iVar9;
    break;
  case 3:
    piVar1 = __fixsfti(a);
    *(uint *)(r + 8) = uVar4;
    *(undefined4 *)(r + 4) = extraout_v1_00;
    *(i128 **)r = piVar1;
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    piVar1 = __fixsfti(a);
    *(usize *)(r + 0xc) = bits;
    *(uint *)(r + 8) = uVar4;
    *(undefined4 *)(r + 4) = extraout_v1;
    *(i128 **)r = piVar1;
    break;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
    iVar2 = 0;
    if ((uint)ABS((float)a) >> 0x17 != 0xff) {
      if ((uint)ABS((float)a) >> 0x17 == 0) {
        if (((uint)a & 0x7fffff) != 0) {
                    /* Unresolved local var: u5 offset@[???]
                       Unresolved local var: u5 shift@[???] */
          bits = 0x3f000000;
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u5 abs_shift_amt@[???] */
          iVar2 = -0x7e - LZCOUNT((int)a << 9);
        }
      }
      else {
        iVar2 = ((uint)a >> 0x17 & 0xff) - 0x7e;
      }
    }
    uVar4 = iVar2 - (iVar2 == uVar8 << 3 | 0x18);
    if ((int)uVar4 < 1) {
      uVar4 = 0;
    }
    else {
      a = ldexp__func_83(a,bits);
    }
                    /* Unresolved local var: usize exponent_limb@[???] */
    uVar5 = uVar4 >> 5;
    iVar2 = (int)(float)a >> 0x18;
    if (uVar5 != 0) {
      iVar6 = uVar5 << 2;
      puVar7 = r;
      do {
        puVar7[0] = 0;
        puVar7[1] = 0;
        puVar7[2] = 0;
        puVar7[3] = 0;
        iVar6 = iVar6 + -4;
        puVar7 = puVar7 + 4;
      } while (iVar6 != 0);
    }
    puVar7 = r + uVar5 * 4;
    *(int *)puVar7 = iVar2 << (uVar4 & 0x1f);
    iVar6 = (uVar8 >> 2) * 4 + uVar5 * -4 + -4;
    do {
      puVar7 = puVar7 + 4;
      *(int *)puVar7 = iVar2;
      iVar6 = iVar6 + -4;
    } while (iVar6 != 0);
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u32 write_value@[???] */
    uVar5 = uVar4 & 7;
    if (uVar8 == 0) {
      r = (u8 *)0x1;
    }
    puVar3 = (uint *)(r + (uVar4 >> 3));
    uVar8 = ((int)(float)a & 0x1ffffffU) << uVar5 | (uint)(byte)*puVar3 & ~(-1 << uVar5);
    if (uVar5 != 7) {
                    /* Unresolved local var: u8 tail@[???] */
      uVar8 = ((uint)*(byte *)((int)puVar3 + 3) & -2 << uVar5) << 0x18 | uVar8;
    }
    *puVar3 = uVar8;
  }
  return;
}

