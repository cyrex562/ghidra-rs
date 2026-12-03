
void __fixsfei(u8 *r,usize bits,f32 a)

{
  int iVar1;
  uint uVar2;
  i128 *piVar3;
  i32 n;
  undefined4 extraout_r1;
  undefined4 extraout_r1_00;
  uint uVar4;
  f32 x;
  uint uVar5;
  undefined4 extraout_r2;
  undefined4 extraout_r2_00;
  undefined4 extraout_r3;
  int iVar6;
  uint uVar7;
  int extraout_r3_00;
  int iVar8;
  u8 *puVar9;
  uint uVar10;
  uint *puVar11;
  i64 iVar12;
  
                    /* Unresolved local var: u16 byte_size@[???] */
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
  uVar5 = (bits & 0xffff) >> 3;
  if ((bits & 7) != 0) {
    uVar5 = uVar5 + 1;
  }
  uVar10 = (uVar5 + uVar2) - 1 & -uVar2;
  uVar5 = uVar10 & 0xffff;
  uVar2 = uVar5 >> 2;
                    /* Unresolved local var: lang.Endian endian@[???]
                       Unresolved local var: math.frexp.Frexp(f32) parts@[???]
                       Unresolved local var: i32 significand_bits_adjusted_to_handle_smin@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: i25 int@[???] */
  switch(uVar2) {
  case 0:
    goto switchD_0005abfc_caseD_0;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???] */
    *(int *)r = (int)(float)a;
    return;
  case 2:
    iVar12 = __aeabi_f2lz(a);
    *(i64 *)r = iVar12;
    return;
  case 3:
    piVar3 = __aeabi_fixsfti((i128 *)&switchD_0005abfc::switchdataD_0005ac00);
    *(i128 **)r = piVar3;
    *(undefined4 *)(r + 4) = extraout_r1_00;
    *(undefined4 *)(r + 8) = extraout_r2_00;
    return;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[4] low_to_high@[???]
                       Unresolved local var: u32[2] low_to_high@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    piVar3 = __aeabi_fixsfti((i128 *)&switchD_0005abfc::switchdataD_0005ac00);
    *(i128 **)r = piVar3;
    *(undefined4 *)(r + 4) = extraout_r1;
    *(undefined4 *)(r + 8) = extraout_r2;
    *(undefined4 *)(r + 0xc) = extraout_r3;
    return;
  default:
                    /* Unresolved local var: math.frexp.Frexp(f32) result@[???]
                       Unresolved local var: u32 v@[???]
                       Unresolved local var: u23 m@[???]
                       Unresolved local var: u8 e@[???] */
    iVar6 = 0;
    x = a;
    if ((uint)ABS((float)a) >> 0x17 != 0xff) {
      if ((uint)ABS((float)a) >> 0x17 == 0) {
        if (((uint)a & 0x7fffff) != 0) {
                    /* Unresolved local var: u5 offset@[???]
                       Unresolved local var: u5 shift@[???] */
          uVar7 = LZCOUNT((int)a << 9);
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u5 abs_shift_amt@[DW_OP_reg4(r4)] */
          uVar4 = (uint)a & 0x80000000;
          if ((uVar7 & 0x1f) < 0x16) {
            uVar4 = uVar4 | (int)a << (uVar7 + 1 & 0x1f) & 0x7fffffU;
          }
          x = (f32)(uVar4 | 0x3f000000);
          iVar6 = -0x7e - uVar7;
        }
      }
      else {
        iVar6 = ((uint)a >> 0x17 & 0xff) - 0x7e;
        x = (f32)((uint)a & 0x807fffff | 0x3f000000);
      }
    }
    n = 0x18;
    if (iVar6 == uVar5 * 8) {
      n = 0x19;
    }
    uVar5 = iVar6 - n;
    uVar4 = uVar5 & ~((int)uVar5 >> 0x1f);
    if (0 < (int)uVar5) {
      a = ldexp__func_92(x,n);
      iVar6 = extraout_r3_00;
    }
                    /* Unresolved local var: usize exponent_limb@[???] */
    uVar5 = uVar4 >> 5;
    iVar1 = (int)(float)a >> 0x18;
    if (uVar5 != 0) {
      iVar8 = uVar5 << 2;
      puVar9 = r;
      do {
        puVar9[0] = 0;
        puVar9[1] = 0;
        puVar9[2] = 0;
        puVar9[3] = 0;
        iVar8 = iVar8 + -4;
        iVar6 = 0;
        puVar9 = puVar9 + 4;
      } while (iVar8 != 0);
    }
    *(int *)(r + uVar5 * 4) = iVar1 << (uVar4 & 0x1f);
    uVar5 = uVar5 << 2 ^ 0xfffffffc;
    do {
      *(int *)(r + -uVar5) = iVar1;
      uVar5 = uVar5 - 4;
    } while (uVar2 * -4 != uVar5);
    if ((uVar10 & 0xffff) == 0) {
      r = (u8 *)0x1;
    }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg8(r8): 0; DW_OP_stack_value]
                       Unresolved local var: u3 store_tail_bits@[???]
                       Unresolved local var: u8 head@[???]
                       Unresolved local var: u32 write_value@[???] */
    uVar2 = uVar4 & 7;
    puVar11 = (uint *)(r + (uVar4 >> 3));
    if (uVar2 != 7) {
      iVar6 = -2;
    }
    uVar5 = (uint)(byte)*puVar11 & ~(-1 << uVar2) | ((int)(float)a & 0x1ffffffU) << uVar2;
                    /* Unresolved local var: u8 tail@[???] */
    if (uVar2 != 7) {
      uVar5 = uVar5 | ((uint)*(byte *)((int)puVar11 + 3) & iVar6 << uVar2) << 0x18;
    }
    *puVar11 = uVar5;
switchD_0005abfc_caseD_0:
    return;
  }
}

