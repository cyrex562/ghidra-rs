
compiler_rt_f128__struct_0_Abi__struct_1 *
__floatuneitf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u8 *a,usize bits)

{
  uint uVar1;
  uint3 *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  u128 *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  ulonglong uVar10;
  uint uVar11;
  longlong lVar12;
  uint uVar13;
  ulonglong uVar14;
  uint uVar15;
  bool bVar16;
  ulonglong uVar17;
  u64 in_stack_ffffffb8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  u128 *local_3c;
  uint local_38;
  uint local_34;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_30 [12];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (a == (u8 *)0x0) {
    uVar8 = 1;
  }
  else {
    uVar8 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)((ZEXT48(a) + 7 & 0xffffffff) >> 3) & 0x3fff) -
                                              1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar8) {
      uVar8 = 8;
    }
  }
  uVar14 = (((ulonglong)((uint)a >> 3) & 0x1fff) - (ulonglong)(((uint)a & 7) == 0)) + uVar8 & -uVar8
  ;
  uVar8 = (uVar14 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar8 < 2) {
    if (uVar8 == 0) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
    if (uVar8 != 1) {
LAB_00075544:
      uVar14 = uVar14 & 0xffff;
      lVar9 = 0;
                    /* Unresolved local var: usize clsb@[???] */
      if (uVar14 != 0) {
        lVar12 = ZEXT48(__return_storage_ptr__) - 4;
        do {
                    /* Unresolved local var: u32 l@[???] */
          uVar8 = uVar8 - 1;
          lVar12 = lVar12 + 4;
          lVar9 = LZCOUNT(*(int *)lVar12) + lVar9;
          if (*(int *)lVar12 != 0) break;
        } while ((uVar8 & 0xffffffff) != 0);
      }
      uVar10 = uVar14 * 8 - lVar9;
      uVar8 = 0;
      if (0x72 < uVar10) {
        uVar8 = uVar10 - 0x73;
      }
      uVar10 = (uVar8 & 0xffffffff) >> 5;
      uVar1 = (uint)uVar8;
      if (uVar10 != 0) {
        lVar9 = ZEXT48(__return_storage_ptr__) + uVar14;
        uVar17 = uVar10;
        do {
          lVar9 = lVar9 + -4;
          if (*(int *)lVar9 != 0) {
            uVar15 = 1;
            uVar13 = 1;
            goto joined_r0x00075720;
          }
          uVar17 = uVar17 - 1;
        } while (uVar17 != 0);
      }
      bVar16 = (*(uint *)((int)&__return_storage_ptr__->hi +
                         (int)((~uVar10 & 0xffffffff) << 2) + (int)uVar14) & ~(-1 << (uVar1 & 0x1f))
               ) != 0;
      uVar15 = (uint)bVar16;
      uVar13 = (uint)bVar16;
joined_r0x00075720:
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1;
      if (uVar14 != 0) {
        uVar13 = uVar15;
        pcVar6 = __return_storage_ptr__;
      }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u120 little_val@[???] */
      iVar4 = (int)uVar14 - (int)((uVar8 & 0xffffffff) >> 3);
      iVar3 = (int)(uVar8 & 7);
      uVar14 = (ulonglong)*(byte *)((int)pcVar6 + iVar4 + -0xc) << 0x18 |
               (ulonglong)*(byte *)((int)pcVar6 + iVar4 + -0xd) << 0x10;
      uVar10 = uVar14 | *(byte *)((int)pcVar6 + iVar4 + -0xf);
      puVar2 = (uint3 *)((int)pcVar6 + iVar4 + -0xb);
      uVar5 = *(uint *)((int)pcVar6 + iVar4 + -8);
      uVar15 = (uint)(uVar10 << 0x10) |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -0xe) << 8 | (uint)(uVar14 >> 0x10) & 0xff;
      puVar7 = (u128 *)(uVar15 << (0x20U - iVar3 & 0x3f) |
                       ((uint)uVar10 & 0xff000000 | (uint)*puVar2) >> iVar3);
      uVar11 = uVar5 >> iVar3 |
               ((uint)(uVar10 << 1) & 0xfe000000 |
               (uint)*(byte *)puVar2 << 0x11 |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -10) << 9 |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -9) << 1) << (~(uVar1 & 7) & 0x1f);
      uVar15 = uVar15 >> iVar3;
      if (5 < (uVar8 & 7)) {
                    /* Unresolved local var: u115 tail_byte@[???]
                       Unresolved local var: u7 tail_bits@[???] */
        uVar15 = (uint)*(byte *)((int)pcVar6 + iVar4 + -0x10) << (0x73 - (uVar1 + 3 & 7) & 0x1f) |
                 uVar15;
      }
      uVar13 = uVar5 << (0x20U - iVar3 & 0x3f) | *(uint *)((int)pcVar6 + iVar4 + -4) >> iVar3 |
               uVar13;
      local_40 = __floatuntitf((compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar15 & 0x7ffff),puVar7
                              );
      local_3c = puVar7;
      local_38 = uVar11;
      local_34 = uVar13;
      ldexp__func_39((f128 *)local_30,(i32)&local_40);
      return local_30[0];
    }
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
    pcVar6 = __floatunsitf(*(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi
                           ,0);
  }
  else if ((uint)uVar8 == 2) {
    pcVar6 = __floatunditf(*(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi
                           ,in_stack_ffffffb8);
  }
  else {
    if (uVar8 == 3) {
      puVar7 = *(u128 **)&__return_storage_ptr__->hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
    else {
      if (uVar8 != 4) goto LAB_00075544;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
      puVar7 = *(u128 **)((int)&__return_storage_ptr__->hi + 4);
      pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi;
    }
    pcVar6 = __floatuntitf(pcVar6,puVar7);
  }
  return pcVar6;
}

