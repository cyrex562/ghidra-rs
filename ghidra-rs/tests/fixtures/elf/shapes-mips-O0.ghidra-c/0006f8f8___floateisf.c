
f32 __floateisf(u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint *puVar5;
  int iVar6;
  u8 *puVar7;
  f32 fVar8;
  f32 in_f12;
  undefined1 a_00 [16];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar4 = 1;
  }
  else {
    uVar2 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar4 = 8;
    if (uVar2 < 8) {
      uVar4 = uVar2;
    }
  }
  uVar4 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar4) - 1 & -uVar4 & 0xffff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  fVar8 = 0.0;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    fVar8 = (f32)(float)*(int *)a;
    break;
  case 2:
    fVar8 = __floatdisf(*(i64 *)a);
    break;
  case 3:
    a_00._8_8_ = (longlong)*(int *)(a + 8);
    a_00._0_8_ = *(undefined8 *)a;
    fVar8 = __floattisf((i128)a_00);
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    fVar8 = __floattisf((i128)*(undefined1 (*) [16])a);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???]
                       Unresolved local var: u32 sign_bits@[???] */
    if (uVar4 == 0) {
      iVar3 = 0;
    }
    else {
      iVar6 = (uVar4 >> 2) - 1;
      iVar3 = 0;
      puVar5 = (uint *)(a + iVar6 * 4);
      uVar2 = *puVar5;
      do {
                    /* Unresolved local var: u32 l@[???] */
        iVar3 = LZCOUNT(*puVar5 ^ (int)uVar2 >> 0x1f) + iVar3;
        if (*puVar5 != (int)uVar2 >> 0x1f) break;
        puVar5 = puVar5 + -1;
        bVar1 = iVar6 != 0;
        iVar6 = iVar6 + -1;
      } while (bVar1);
    }
    uVar4 = (uVar4 << 3 | 1) - iVar3;
    uVar2 = uVar4 - 0x1b;
    if (uVar4 < uVar2) {
      uVar2 = 0;
    }
    uVar4 = uVar2 >> 5;
    if (uVar4 != 0) {
      iVar3 = uVar4 << 2;
      puVar7 = a;
      do {
        if (*(int *)puVar7 != 0) {
          uVar4 = 1;
          goto LAB_0006fae4;
        }
        iVar3 = iVar3 + -4;
        puVar7 = puVar7 + 4;
      } while (iVar3 != 0);
    }
    uVar4 = (uint)((*(uint *)(a + uVar4 * 4) & ~(-1 << (uVar2 & 0x1f))) != 0);
LAB_0006fae4:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    fVar8 = ldexp__func_83(in_f12,uVar4);
  }
  return fVar8;
}

