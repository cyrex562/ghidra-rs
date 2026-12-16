
compiler_rt_f128__struct_0_Abi__struct_1 *
__floateitf(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u8 *a,usize bits)

{
  uint uVar1;
  uint3 *puVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  i128 *piVar8;
  ulonglong uVar7;
  ulonglong uVar9;
  longlong lVar10;
  ulonglong uVar11;
  uint uVar12;
  longlong lVar13;
  uint uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  uint uVar17;
  bool bVar18;
  i64 in_stack_ffffffb8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_40;
  i128 *local_3c;
  uint local_38;
  uint local_34;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_30 [12];
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (a == (u8 *)0x0) {
    uVar9 = 1;
  }
  else {
    uVar9 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)((ZEXT48(a) + 7 & 0xffffffff) >> 3) & 0x3fff) -
                                              1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar9) {
      uVar9 = 8;
    }
  }
  uVar15 = (((ulonglong)((uint)a >> 3) & 0x1fff) - (ulonglong)(((uint)a & 7) == 0)) + uVar9 & -uVar9
  ;
  uVar9 = (uVar15 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar9 < 2) {
    if (uVar9 == 0) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
    if (uVar9 != 1) {
LAB_00077814:
      uVar7 = uVar15 & 0xffff;
      lVar10 = 0;
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
      if (uVar7 != 0) {
        lVar13 = ZEXT48(__return_storage_ptr__) - 4;
        uVar1 = *(int *)&__return_storage_ptr__->hi >> 0x1f;
        lVar10 = 0;
        uVar16 = uVar9;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
        do {
          uVar16 = uVar16 - 1;
          lVar13 = lVar13 + 4;
          lVar10 = LZCOUNT(*(uint *)lVar13 ^ uVar1) + lVar10;
          if (*(uint *)lVar13 != uVar1) break;
        } while ((uVar16 & 0xffffffff) != 0);
      }
      uVar11 = (uVar7 << 3 | 1) - lVar10;
      uVar16 = 0;
      if (0x73 < uVar11) {
        uVar16 = uVar11 - 0x74;
      }
      uVar11 = (uVar16 & 0xffffffff) >> 5;
      uVar1 = (uint)uVar16;
      if (uVar11 != 0) {
        lVar10 = ZEXT48(__return_storage_ptr__) + (uVar15 & 0xfffc);
        uVar15 = uVar11;
        do {
          lVar10 = lVar10 + -4;
          if (*(int *)lVar10 != 0) {
            uVar17 = 1;
            uVar14 = 1;
            goto joined_r0x00077a18;
          }
          uVar15 = uVar15 - 1;
        } while (uVar15 != 0);
      }
      bVar18 = (*(uint *)((int)__return_storage_ptr__ +
                         (int)((uVar9 - uVar11 & 0xffffffff) << 2) + -4) & ~(-1 << (uVar1 & 0x1f)))
               != 0;
      uVar17 = (uint)bVar18;
      uVar14 = (uint)bVar18;
joined_r0x00077a18:
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x1;
      if (uVar7 != 0) {
        uVar14 = uVar17;
        pcVar6 = __return_storage_ptr__;
      }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???] */
                    /* Unresolved local var: u120 little_val@[???] */
      iVar4 = (int)uVar7 - (int)((uVar16 & 0xffffffff) >> 3);
      uVar16 = uVar16 & 7;
      iVar3 = (int)uVar16;
      puVar2 = (uint3 *)((int)pcVar6 + iVar4 + -0xb);
      uVar5 = *(uint *)((int)pcVar6 + iVar4 + -8);
      uVar9 = (ulonglong)*(byte *)((int)pcVar6 + iVar4 + -0xc) << 0x18 |
              (ulonglong)*(byte *)((int)pcVar6 + iVar4 + -0xd) << 0x10;
      uVar15 = uVar9 | *(byte *)((int)pcVar6 + iVar4 + -0xf);
      uVar17 = (uint)(uVar15 << 0x10) |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -0xe) << 8 | (uint)(uVar9 >> 0x10) & 0xff;
      piVar8 = (i128 *)(uVar17 << (0x20U - iVar3 & 0x3f) |
                       ((uint)uVar15 & 0xff000000 | (uint)*puVar2) >> iVar3);
      uVar12 = uVar5 >> iVar3 |
               ((uint)(uVar15 << 1) & 0xfe000000 |
               (uint)*(byte *)puVar2 << 0x11 |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -10) << 9 |
               (uint)*(byte *)((int)pcVar6 + iVar4 + -9) << 1) << (~(uVar1 & 7) & 0x1f);
      uVar17 = uVar17 >> iVar3;
      if (4 < uVar16) {
                    /* Unresolved local var: u116 tail_byte@[???]
                       Unresolved local var: u7 tail_bits@[???] */
        uVar17 = (uint)*(byte *)((int)pcVar6 + (iVar4 - (int)(uVar16 + 0x7b >> 3))) <<
                 (0x74 - (uVar1 & 3) & 0x17) | uVar17;
      }
      uVar14 = uVar5 << (0x20U - iVar3 & 0x3f) | *(uint *)((int)pcVar6 + iVar4 + -4) >> iVar3 |
               uVar14;
      local_40 = __floattitf((compiler_rt_f128__struct_0_Abi__struct_1 *)
                             ((int)(uVar17 << 0xc | uVar17 >> 0x14) >> 0xc),piVar8);
      local_3c = piVar8;
      local_38 = uVar12;
      local_34 = uVar14;
      ldexp__func_39((f128 *)local_30,(i32)&local_40);
      return local_30[0];
    }
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
    pcVar6 = __floatsitf(*(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi,0
                        );
  }
  else if ((uint)uVar9 == 2) {
    pcVar6 = __floatditf(*(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi,
                         in_stack_ffffffb8);
  }
  else {
    if (uVar9 == 3) {
      piVar8 = *(i128 **)&__return_storage_ptr__->hi;
      pcVar6 = (compiler_rt_f128__struct_0_Abi__struct_1 *)((int)piVar8 >> 0x1f);
    }
    else {
      if (uVar9 != 4) goto LAB_00077814;
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
      piVar8 = *(i128 **)((int)&__return_storage_ptr__->hi + 4);
      pcVar6 = *(compiler_rt_f128__struct_0_Abi__struct_1 **)&__return_storage_ptr__->hi;
    }
    pcVar6 = __floattitf(pcVar6,piVar8);
  }
  return pcVar6;
}

