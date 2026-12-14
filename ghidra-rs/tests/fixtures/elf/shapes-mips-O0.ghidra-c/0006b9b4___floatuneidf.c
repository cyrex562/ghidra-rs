
f64 __floatuneidf(u8 *a,usize bits)

{
  u8 *puVar1;
  uint uVar2;
  ushort *puVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint n;
  uint uVar7;
  f64 fVar8;
  f64 in_f12_13;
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
  uVar2 = (((bits & 0xfff8) >> 3) + (uint)((bits & 7) != 0) + uVar4) - 1 & -uVar4 & 0xffff;
  uVar4 = uVar2 >> 2;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  fVar8 = 0.0;
  switch(uVar4) {
  case 0:
    break;
  case 1:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    fVar8 = (f64)((double)CONCAT44(0x43300000,*(undefined4 *)a) - 4503599627370496.0);
    break;
  case 2:
    fVar8 = __floatundidf(*(u64 *)a);
    break;
  case 3:
    a_00._12_4_ = 0;
    a_00._0_12_ = *(undefined1 (*) [12])a;
    fVar8 = __floatuntidf((u128)a_00);
    break;
  case 4:
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???] */
    fVar8 = __floatuntidf((u128)*(undefined1 (*) [16])a);
    break;
  default:
                    /* Unresolved local var: usize clsb@[???] */
    if (uVar2 == 0) {
      iVar5 = 0;
    }
    else {
      puVar1 = a + uVar2;
      iVar5 = 0;
      do {
        uVar4 = uVar4 - 1;
        puVar1 = puVar1 + -4;
                    /* Unresolved local var: u32 l@[???] */
        iVar5 = LZCOUNT(*(int *)puVar1) + iVar5;
        if (*(int *)puVar1 != 0) break;
      } while (uVar4 != 0);
    }
    uVar4 = uVar2 * 8 - iVar5;
    uVar7 = uVar4 - 0x37;
    if (uVar4 < uVar7) {
      uVar7 = 0;
    }
    uVar4 = uVar7 >> 5;
    if (uVar4 != 0) {
      iVar5 = uVar4 << 2;
      puVar1 = a;
      do {
        if (*(int *)puVar1 != 0) {
          uVar4 = 1;
          goto LAB_0006bbb4;
        }
        iVar5 = iVar5 + -4;
        puVar1 = puVar1 + 4;
      } while (iVar5 != 0);
    }
    uVar4 = (uint)((*(uint *)(a + uVar4 * 4) & ~(-1 << (uVar7 & 0x1f))) != 0);
LAB_0006bbb4:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: u3 bit_shift@[???] */
    n = uVar7 & 7;
    if (uVar2 == 0) {
      a = (u8 *)0x1;
    }
    puVar3 = (ushort *)(a + (uVar7 >> 3));
                    /* Unresolved local var: u56 little_val@[???] */
    uVar2 = *(uint *)(puVar3 + 1) >> 0x10 | (uint)(byte)puVar3[3] << 0x10;
    uVar6 = uVar2 >> n;
    if (1 < n) {
      uVar6 = (uint)*(byte *)((int)puVar3 + 7) << (-uVar7 & 0x17 | 0x10) | uVar6;
    }
    __floatundidf(CONCAT44(uVar6,((uint)*puVar3 | *(uint *)(puVar3 + 1) << 0x10) >> n |
                                 (uVar2 << 1) << (n ^ 0x1f) | uVar4) & 0x7fffffffffffff);
    fVar8 = ldexp__func_29(in_f12_13,n);
  }
  return fVar8;
}

