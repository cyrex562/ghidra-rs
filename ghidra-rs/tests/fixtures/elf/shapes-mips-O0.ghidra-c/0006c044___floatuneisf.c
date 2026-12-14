
f32 __floatuneisf(u8 *a,usize bits)

{
  u8 *puVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  float fVar5;
  f32 in_f12;
  undefined1 a_00 [16];
  
                    /* Unresolved local var: u16 byte_size@[???]
                       Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar2 = 1;
  }
  else {
    uVar4 = 1 << (0x20U - LZCOUNT(((bits + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0x1f) & 0x1ffff;
    uVar2 = 8;
    if (uVar4 < 8) {
      uVar2 = uVar4;
    }
  }
  uVar4 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar2) - 1 & -uVar2 & 0xffff;
  uVar2 = uVar4 >> 2;
  fVar5 = 0.0;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  switch(uVar2) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    fVar5 = (float)((double)CONCAT44(0x43300000,*(undefined4 *)a) - 4503599627370496.0);
    break;
  case 2:
    fVar5 = (float)__floatundisf(*(u64 *)a);
    break;
  case 3:
    a_00._12_4_ = 0;
    a_00._0_12_ = *(undefined1 (*) [12])a;
    fVar5 = (float)__floatuntisf((u128)a_00);
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    fVar5 = (float)__floatuntisf((u128)*(undefined1 (*) [16])a);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar4 == 0) {
      iVar3 = 0;
    }
    else {
      puVar1 = a + uVar4;
      iVar3 = 0;
      do {
        uVar2 = uVar2 - 1;
        puVar1 = puVar1 + -4;
                    /* Unresolved local var: u32 l@[???] */
        iVar3 = LZCOUNT(*(int *)puVar1) + iVar3;
        if (*(int *)puVar1 != 0) break;
      } while (uVar2 != 0);
    }
    uVar2 = uVar4 * 8 - iVar3;
    uVar4 = uVar2 - 0x1a;
    if (uVar2 < uVar4) {
      uVar4 = 0;
    }
    uVar2 = uVar4 >> 5;
    if (uVar2 != 0) {
      iVar3 = uVar2 << 2;
      puVar1 = a;
      do {
        if (*(int *)puVar1 != 0) {
          uVar2 = 1;
          goto LAB_0006c238;
        }
        iVar3 = iVar3 + -4;
        puVar1 = puVar1 + 4;
      } while (iVar3 != 0);
    }
    uVar2 = (uint)((*(uint *)(a + uVar2 * 4) & ~(-1 << (uVar4 & 0x1f))) != 0);
LAB_0006c238:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???] */
    fVar5 = (float)ldexp__func_83(in_f12,uVar2);
  }
  return (f32)fVar5;
}

