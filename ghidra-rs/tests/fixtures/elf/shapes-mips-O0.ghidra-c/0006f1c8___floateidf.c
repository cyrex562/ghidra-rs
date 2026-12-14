
f64 __floateidf(u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  ushort *puVar4;
  int iVar5;
  uint *puVar6;
  u8 *puVar7;
  uint n;
  int iVar8;
  uint uVar9;
  f64 fVar10;
  f64 in_f12_13;
  undefined1 a_00 [16];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar3 = 1;
  }
  else {
    uVar2 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar3 = 8;
    if (uVar2 < 8) {
      uVar3 = uVar2;
    }
  }
  uVar3 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar3) - 1 & -uVar3 & 0xffff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  fVar10 = 0.0;
  switch(uVar3 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    fVar10 = (f64)(double)*(int *)a;
    break;
  case 2:
    fVar10 = __floatdidf(*(i64 *)a);
    break;
  case 3:
    a_00._8_8_ = (longlong)*(int *)(a + 8);
    a_00._0_8_ = *(undefined8 *)a;
    fVar10 = __floattidf((i128)a_00);
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    fVar10 = __floattidf((i128)*(undefined1 (*) [16])a);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    if (uVar3 == 0) {
      iVar5 = 0;
    }
    else {
      iVar8 = (uVar3 >> 2) - 1;
      iVar5 = 0;
      puVar6 = (uint *)(a + iVar8 * 4);
      uVar2 = *puVar6;
      do {
                    /* Unresolved local var: u32 l@[???] */
        iVar5 = LZCOUNT(*puVar6 ^ (int)uVar2 >> 0x1f) + iVar5;
        if (*puVar6 != (int)uVar2 >> 0x1f) break;
        puVar6 = puVar6 + -1;
        bVar1 = iVar8 != 0;
        iVar8 = iVar8 + -1;
      } while (bVar1);
    }
    uVar2 = (uVar3 << 3 | 1) - iVar5;
    uVar9 = uVar2 - 0x38;
    if (uVar2 < uVar9) {
      uVar9 = 0;
    }
    uVar2 = uVar9 >> 5;
    if (uVar2 != 0) {
      iVar5 = uVar2 << 2;
      puVar7 = a;
      do {
        if (*(int *)puVar7 != 0) {
          uVar2 = 1;
          goto LAB_0006f3c4;
        }
        iVar5 = iVar5 + -4;
        puVar7 = puVar7 + 4;
      } while (iVar5 != 0);
    }
    uVar2 = (uint)((*(uint *)(a + uVar2 * 4) & ~(-1 << (uVar9 & 0x1f))) != 0);
LAB_0006f3c4:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u56 val@[???] */
    n = uVar9 & 7;
    if (uVar3 == 0) {
      a = (u8 *)0x1;
    }
    puVar4 = (ushort *)(a + (uVar9 >> 3));
                    /* Unresolved local var: u56 little_val@[???] */
    uVar3 = *(uint *)(puVar4 + 1) >> 0x10 | (uint)(byte)puVar4[3] << 0x10;
    uVar9 = uVar3 >> n;
    if (n != 0) {
                    /* Unresolved local var: u6 tail_bits@[DW_OP_reg6(a2)] */
      uVar9 = (uint)*(byte *)((int)puVar4 + 7) << (0x38 - n & 0x1f) | uVar9;
    }
    __floatdidf(CONCAT44((int)(uVar9 << 8) >> 8,
                         ((uint)*puVar4 | *(uint *)(puVar4 + 1) << 0x10) >> n |
                         (uVar3 << 1) << (n ^ 0x1f) | uVar2));
    fVar10 = ldexp__func_29(in_f12_13,n);
  }
  return fVar10;
}

