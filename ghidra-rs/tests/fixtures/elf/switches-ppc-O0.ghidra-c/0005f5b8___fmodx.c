
/* WARNING: Type propagation algorithm not settling */

compiler_rt_f80__struct_2_Abi *
__fmodx(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,compiler_rt_f80__struct_2_Abi *a,
       compiler_rt_f80__struct_2_Abi *b)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  bool bVar4;
  compiler_rt_comparef_Order cVar7;
  ulonglong uVar5;
  ulonglong uVar6;
  compiler_rt_f80__struct_2_Abi *a_00;
  undefined4 uVar9;
  longlong lVar8;
  u16 uVar10;
  undefined4 in_register_00000028;
  int iVar11;
  ulonglong in_r6;
  ulonglong uVar12;
  ulonglong in_r7;
  uint uVar13;
  longlong lVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  bool bVar24;
  compiler_rt_f80__struct_2_Abi *in_stack_00000018;
  compiler_rt_f80__struct_2_Abi *in_stack_0000001c;
  ushort in_stack_00000022;
  compiler_rt_f80__struct_2_Abi *local_148;
  uint local_144;
  u16 local_140;
  undefined1 local_138 [16];
  compiler_rt_f80__struct_2_Abi *local_128 [4];
  compiler_rt_f80__struct_2_Abi *local_118;
  uint local_114;
  u16 local_110;
  compiler_rt_f80__struct_2_Abi *local_108;
  uint local_104;
  u16 local_100;
  undefined4 local_98;
  undefined4 local_94;
  int local_90 [8];
  compiler_rt_f80__struct_2_Abi *local_70;
  uint local_6c [5];
  compiler_rt_f80__struct_2_Abi *local_58;
  uint local_54;
  u16 local_50;
  
  uVar10 = (u16)in_r7;
  uVar5 = CONCAT44(in_register_00000028,b);
  uVar22 = ZEXT48(in_stack_0000001c);
  uVar23 = ZEXT48(in_stack_00000018);
  uVar20 = (ulonglong)in_stack_00000022;
  uVar6 = uVar22;
                    /* Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 bRep@[???]
                       Unresolved local var: i32 expA@[???]
                       Unresolved local var: i32 expB@[???]
                       Unresolved local var: u64 highA@[???]
                       Unresolved local var: u64 highB@[???]
                       Unresolved local var: u64 lowA@[???]
                       Unresolved local var: u64 lowB@[???]
                       Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
  cVar7 = __cmpxf2(in_stack_00000018,in_stack_0000001c);
  a_00 = (compiler_rt_f80__struct_2_Abi *)uVar6;
  if (cVar7 != eq) {
    uVar6 = uVar22;
    cVar7 = __cmpxf2(in_stack_00000018,in_stack_0000001c);
    a_00 = (compiler_rt_f80__struct_2_Abi *)uVar6;
    if ((cVar7 == eq) && (uVar6 = in_r7 & 0x7fff, uVar6 != 0x7fff)) {
      bVar3 = true;
      bVar24 = true;
      local_144 = (uint)in_r6;
      if (in_stack_00000018 < b) {
        if (ZEXT48(in_stack_0000001c) < (in_r6 & 0xffffffff)) goto LAB_0005f6b8;
LAB_0005f950:
        bVar4 = false;
        if (in_stack_00000018 != b) goto LAB_0005f960;
LAB_0005f6c4:
        bVar24 = bVar4;
        if ((uVar20 & 0x7fff) < (in_r7 & 0x7fff)) goto LAB_0005f6cc;
LAB_0005f96c:
        bVar3 = false;
        uVar12 = uVar20 & 0x7fff ^ in_r7 & 0x7fff;
      }
      else {
        bVar24 = false;
        if ((in_r6 & 0xffffffff) <= ZEXT48(in_stack_0000001c)) goto LAB_0005f950;
LAB_0005f6b8:
        bVar4 = true;
        if (in_stack_00000018 == b) goto LAB_0005f6c4;
LAB_0005f960:
        if ((in_r7 & 0x7fff) <= (uVar20 & 0x7fff)) goto LAB_0005f96c;
LAB_0005f6cc:
        uVar12 = uVar20 & 0x7fff ^ in_r7 & 0x7fff;
      }
      if (uVar12 == 0) {
        bVar3 = bVar24;
      }
      if (!bVar3) {
        if ((uVar22 == in_r6 && uVar12 == 0) && (uVar23 ^ uVar5) == 0) {
          __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_58,
                   (compiler_rt_f80__struct_2_Abi *)(uVar23 ^ uVar5),
                   (compiler_rt_f80__struct_2_Abi *)0x0);
          local_108 = local_58;
          local_144 = local_54;
          uVar10 = local_50;
        }
        else {
          local_108 = b;
        }
        goto LAB_0005f830;
      }
      if (uVar6 == 0) {
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
        uVar6 = (in_r7 & 0x7fff) << 0x10 | (ulonglong)((uint)b >> 0x10);
        if (uVar6 == 0) {
          lVar14 = LZCOUNT((int)b << 0x10 | (uint)(in_r6 >> 0x10) & 0xffff) + 0x20;
          uVar9 = (undefined4)((in_r6 & 0xffff) << 0x10);
          if ((in_r6 & 0xffff) != 0) goto LAB_0005f9f8;
LAB_0005fa54:
          lVar8 = 0x40;
        }
        else {
          lVar14 = LZCOUNT((int)uVar6);
          uVar9 = (undefined4)((in_r6 & 0xffff) << 0x10);
          if ((in_r6 & 0xffff) == 0) goto LAB_0005fa54;
LAB_0005f9f8:
          lVar8 = LZCOUNT(uVar9);
        }
        if (((in_r6 | uVar5) & 0xffffffff) >> 0x10 == 0 &&
            (((uint)b & 0xffff) == 0 && (in_r7 & 0x7fff) == 0)) {
          lVar14 = lVar8 + 0x40;
        }
        uVar6 = lVar14 + 0x70;
        local_6c[4] = 0;
        local_6c[3] = 0;
        uVar2 = (uint)uVar6 & 0x1f;
        local_6c[2] = 0;
        local_6c[1] = 0;
        local_90[7] = 0;
        local_90[6] = 0;
        uVar13 = (uint)(uVar6 >> 3) & 0xc;
        uVar1 = *(uint *)((int)local_6c + uVar13);
        in_r6 = (ulonglong)(uVar1 << uVar2);
        uVar5 = (ulonglong)
                (*(int *)((int)local_90 + uVar13 + 0x20) << uVar2 | uVar1 >> (0x20 - uVar2 & 0x3f));
        uVar6 = 1 - (uVar6 & 0x7f);
        local_70 = b;
        local_6c[0] = local_144;
        if ((in_stack_00000022 & 0x7fff) == 0) goto LAB_0005fad8;
LAB_0005f6f8:
        uVar12 = uVar6;
        uVar15 = uVar20 & 0x7fff;
        if ((int)(uVar20 & 0x7fff) < (int)uVar6) goto LAB_0005f704;
LAB_0005fb74:
        uVar12 = 0;
        uVar15 = 0;
        bVar24 = (uVar5 & 0xffffffff) == uVar23;
        uVar20 = 1;
        if (uVar23 <= (uVar5 & 0xffffffff)) goto LAB_0005fb8c;
      }
      else {
        if ((in_stack_00000022 & 0x7fff) != 0) goto LAB_0005f6f8;
LAB_0005fad8:
                    /* Unresolved local var: u80 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
        if (in_stack_00000018 == (compiler_rt_f80__struct_2_Abi *)0x0) {
          lVar14 = LZCOUNT(in_stack_0000001c) + 0x20;
          if ((in_stack_00000022 & 0x7fff) != 0) goto LAB_0005faf0;
LAB_0005fb08:
          lVar14 = lVar14 + 0x40;
        }
        else {
          lVar14 = LZCOUNT(in_stack_00000018);
          if ((in_stack_00000022 & 0x7fff) == 0) goto LAB_0005fb08;
LAB_0005faf0:
          lVar14 = LZCOUNT(in_stack_00000022 & 0x7fff) + 0x20;
        }
        uVar20 = lVar14 + 0x40;
        local_90[5] = 0;
        local_90[4] = 0;
        uVar2 = (uint)uVar20 & 0x1f;
        local_90[3] = 0;
        local_90[2] = 0;
        local_94 = 0;
        local_98 = 0;
        uVar13 = (uint)(uVar20 >> 3) & 0xc;
        uVar1 = *(uint *)((int)local_90 + uVar13 + 4);
        uVar15 = 1 - (uVar20 & 0x7f);
        uVar22 = (ulonglong)(uVar1 << uVar2);
        uVar23 = (ulonglong)
                 (*(int *)((int)local_90 + uVar13) << uVar2 | uVar1 >> (0x20 - uVar2 & 0x3f));
        uVar12 = uVar6;
        if ((int)uVar6 <= (int)uVar15) goto LAB_0005fb74;
LAB_0005f704:
        uVar6 = uVar15;
                    /* Unresolved local var: u64 high@[???]
                       Unresolved local var: u64 low@[???] */
        lVar14 = uVar12 - uVar6;
        uVar12 = 0;
        uVar20 = 0;
        do {
          uVar16 = in_r6 - uVar22;
          uVar15 = uVar5 & 0xffffffff;
          uVar18 = 1;
          uVar17 = uVar5 - (uVar23 + (in_r6 < uVar22));
          uVar21 = 1;
          if (uVar15 < uVar23) {
            if ((in_r6 & 0xffffffff) < uVar22) goto LAB_0005f8dc;
LAB_0005f8fc:
            uVar18 = 0;
            if (uVar15 != uVar23) goto LAB_0005f904;
LAB_0005f8e0:
            uVar19 = uVar12 - (uVar20 < uVar18);
            uVar21 = uVar18;
            if ((longlong)uVar19 < 0) goto LAB_0005f890;
LAB_0005f914:
            uVar20 = uVar20 - uVar21;
            if ((uVar20 | uVar16) == 0 && (uVar19 == 0 && uVar17 == 0)) {
              __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_118,
                       (compiler_rt_f80__struct_2_Abi *)(uVar20 | uVar16),
                       (compiler_rt_f80__struct_2_Abi *)0x0);
              local_108 = local_118;
              local_144 = local_114;
              uVar10 = local_110;
              goto LAB_0005f830;
            }
            uVar15 = (uVar20 & 0x7fffffff) << 1 | (uVar17 & 0xffffffff) >> 0x1f;
            uVar12 = (uVar19 & 0x7fffffff) << 1 | (uVar20 & 0xffffffff) >> 0x1f;
          }
          else {
            uVar21 = 0;
            if (uVar22 <= (in_r6 & 0xffffffff)) goto LAB_0005f8fc;
LAB_0005f8dc:
            if (uVar15 == uVar23) goto LAB_0005f8e0;
LAB_0005f904:
            uVar19 = uVar12 - (uVar20 < uVar21);
            if (-1 < (longlong)uVar19) goto LAB_0005f914;
LAB_0005f890:
            uVar15 = (uVar20 & 0x7fffffff) << 1 | (uVar5 & 0xffffffff) >> 0x1f;
            uVar12 = (uVar12 & 0x7fffffff) << 1 | uVar20 >> 0x1f;
            uVar17 = uVar5;
            uVar16 = in_r6;
          }
          uVar5 = (uVar17 & 0x7fffffff) << 1 | (uVar16 & 0xffffffff) >> 0x1f;
          in_r6 = (uVar16 & 0x7fffffff) << 1;
          lVar14 = lVar14 + -1;
          uVar20 = uVar15;
        } while (lVar14 != 0);
        bVar24 = uVar5 == uVar23;
        uVar20 = 1;
        if (uVar23 <= uVar5) {
LAB_0005fb8c:
          uVar20 = 0;
        }
      }
      if (bVar24) {
        uVar20 = (ulonglong)((in_r6 & 0xffffffff) < uVar22);
      }
      if (-1 < (longlong)(uVar12 - (uVar15 < uVar20))) {
        bVar24 = in_r6 < uVar22;
        in_r6 = in_r6 - uVar22;
        uVar5 = uVar5 - (uVar23 + bVar24);
        if ((uVar15 == uVar20 && in_r6 == 0) && (uVar12 == uVar15 < uVar20 && uVar5 == 0)) {
          __mulxf3((compiler_rt_f80__struct_2_Abi *)&local_108,
                   (compiler_rt_f80__struct_2_Abi *)in_r6,(compiler_rt_f80__struct_2_Abi *)0x0);
          local_144 = local_104;
          uVar10 = local_100;
          goto LAB_0005f830;
        }
      }
      local_108 = (compiler_rt_f80__struct_2_Abi *)uVar5;
      if (-1 < (int)local_108) {
        do {
        } while( true );
      }
      iVar11 = (int)uVar6;
      uVar10 = uVar10 & 0x8000;
      if (iVar11 < -0x3f) {
        local_108 = (compiler_rt_f80__struct_2_Abi *)0x0;
        local_144 = 0;
      }
      else if (iVar11 < 1) {
        uVar13 = 1 - iVar11;
        uVar2 = (uint)local_108 >> (-iVar11 - 0x1fU & 0x3f);
        uVar1 = (int)local_108 << (0x20 - uVar13 & 0x3f);
        local_108 = (compiler_rt_f80__struct_2_Abi *)((uint)local_108 >> (uVar13 & 0x3f));
        local_144 = (uint)in_r6 >> (uVar13 & 0x3f) | uVar1 | uVar2;
      }
      else {
        local_144 = (uint)in_r6;
        uVar10 = uVar10 | (ushort)uVar6;
      }
      goto LAB_0005f830;
    }
  }
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_128,a_00,b);
  __mulxf3((compiler_rt_f80__struct_2_Abi *)local_138,a_00,b);
  __divxf3((compiler_rt_f80__struct_2_Abi *)&local_148,
           (compiler_rt_f80__struct_2_Abi *)local_138._4_4_,local_128[0]);
  local_108 = local_148;
  uVar10 = local_140;
LAB_0005f830:
  *(compiler_rt_f80__struct_2_Abi **)&__return_storage_ptr__->mantissa = local_108;
  __return_storage_ptr__->exponent = uVar10;
  *(uint *)((int)&__return_storage_ptr__->mantissa + 4) = local_144;
  return local_108;
}

