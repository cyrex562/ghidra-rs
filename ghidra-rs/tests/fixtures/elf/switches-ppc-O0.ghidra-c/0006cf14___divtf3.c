
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

compiler_rt_f128__struct_0_Abi__struct_1 *
__divtf3(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,
        compiler_rt_f128__struct_0_Abi__struct_1 *a,compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  uint uVar6;
  uint *puVar7;
  undefined1 *puVar8;
  undefined4 in_register_00000020;
  undefined4 in_register_00000028;
  ulonglong in_r6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  uint in__r7;
  ulonglong uVar10;
  ulonglong uVar11;
  int iVar13;
  longlong lVar12;
  ulonglong in_r8;
  ulonglong in_r9;
  longlong lVar14;
  ulonglong in_r10;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint uVar22;
  int iVar23;
  ulonglong uVar24;
  ulonglong uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  longlong lVar28;
  int iVar29;
  uint uVar30;
  int iVar31;
  ulonglong uVar32;
  longlong lVar33;
  ulonglong uVar34;
  int iVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  ulonglong uVar38;
  ulonglong uVar39;
  ulonglong uVar40;
  ulonglong uVar41;
  ulonglong uVar42;
  int iVar43;
  ulonglong uVar44;
  longlong lVar45;
  ulonglong uVar46;
  ulonglong uVar47;
  ulonglong uVar48;
  ulonglong uVar49;
  ulonglong uVar50;
  bool bVar51;
  bool bVar52;
  bool bVar53;
  bool bVar54;
  int local_50c;
  undefined1 local_4d8 [32];
  uint local_4b8 [8];
  uint local_498 [8];
  undefined1 local_478 [24];
  undefined1 local_460 [40];
  uint local_438 [16];
  uint local_3f8 [16];
  uint local_3b8 [8];
  uint local_398 [196];
  int local_88 [8];
  int local_68 [26];
  
  uVar50 = CONCAT44(in_register_00000028,b);
  uVar5 = CONCAT44(in_register_00000020,a);
                    /* Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 implicitBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 exponentMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 bSignificand@[???]
                       Unresolved local var: u64 q63b@[???]
                       Unresolved local var: u64 recip64@[???]
                       Unresolved local var: u64 correction64@[???]
                       Unresolved local var: u128 correction@[???]
                       Unresolved local var: u128 reciprocal@[???]
                       Unresolved local var: u64 q127blo@[???]
                       Unresolved local var: u64 cLo@[???]
                       Unresolved local var: u128 quotient@[???]
                       Unresolved local var: u128 residual@[???]
                       Unresolved local var: i32 quotientExponent@[???]
                       Unresolved local var: i32 writtenExponent@[???] */
  uVar30 = (uint)__return_storage_ptr__ >> 0x10 & 0x7fff;
  uVar4 = (in__r7 ^ (uint)__return_storage_ptr__) & 0x80000000;
  uVar6 = in__r7 >> 0x10 & 0x7fff;
  uVar26 = ZEXT48(__return_storage_ptr__) & 0xffff;
  uVar32 = (ulonglong)in__r7 & 0xffff;
  if ((uVar30 - 0x7fff < 0xffff8002) || (uVar6 - 0x7fff < 0xffff8002)) {
    uVar16 = (uint)__return_storage_ptr__ & 0x7fffffff;
    lVar28 = LZCOUNT(b);
    pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_r6;
    lVar33 = LZCOUNT(pcVar9);
    if (b != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
      pcVar9 = b;
    }
    bVar52 = uVar16 < 0x7fff0001;
    if ((uVar16 ^ 0x7fff0000) == 0) {
      bVar52 = a == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      if (uVar5 == 0) goto LAB_0006e000;
LAB_0006e01c:
      if (!bVar52) {
LAB_0006e008:
        return (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)__return_storage_ptr__ | 0x8000);
      }
    }
    else {
      if (!(uVar5 == 0 && (uVar16 ^ 0x7fff0000) == 0)) goto LAB_0006e01c;
LAB_0006e000:
      if (pcVar9 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) goto LAB_0006e008;
    }
    uVar17 = in__r7 & 0x7fffffff;
    bVar52 = true;
    if (uVar17 < 0x7fff0001) {
      if (uVar17 == 0x7fff0000) goto LAB_0006e134;
LAB_0006e03c:
      if ((in_r9 & 0xffffffff) == 0) goto LAB_0006e144;
LAB_0006e044:
      bVar51 = (int)in_r9 == 0;
      if (in_r8 != 0 || uVar17 != 0x7fff0000) goto LAB_0006e158;
    }
    else {
      bVar52 = false;
      if (uVar17 != 0x7fff0000) goto LAB_0006e03c;
LAB_0006e134:
      bVar52 = (int)in_r8 == 0;
      if ((in_r9 & 0xffffffff) != 0) goto LAB_0006e044;
LAB_0006e144:
      bVar51 = (int)in_r10 == 0;
      if (in_r8 != 0 || uVar17 != 0x7fff0000) {
LAB_0006e158:
        bVar51 = bVar52;
      }
    }
    if (!bVar51) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)(in__r7 | 0x8000);
    }
    if ((in_r6 == 0 && uVar5 == 0) && (uVar50 == 0 && uVar16 == 0x7fff0000)) {
      if ((in_r10 == 0 && in_r8 == 0) && (in_r9 == 0 && (uVar17 ^ 0x7fff0000) == 0)) {
        return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff8000;
      }
      puVar8 = local_4d8;
    }
    else {
      if ((in_r10 == 0 && in_r8 == 0) && (in_r9 == 0 && (uVar17 ^ 0x7fff0000) == 0)) {
        puVar7 = local_4b8;
        goto LAB_0006e240;
      }
      if (!((in_r6 != 0 || uVar5 != 0) ||
           (uVar50 != 0 || ((uint)__return_storage_ptr__ & 0x7fffffff) != 0))) {
        if ((in_r10 == 0 && in_r8 == 0) && (in_r9 == 0 && (in__r7 & 0x7fffffff) == 0)) {
          return (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff8000;
        }
        puVar7 = local_498;
        goto LAB_0006e240;
      }
      if ((in_r10 != 0 || in_r8 != 0) || (in_r9 != 0 || (in__r7 & 0x7fffffff) != 0)) {
        local_50c = 0;
        if ((uVar5 != 0 || uVar16 != 0x10000) &&
           (((uint)__return_storage_ptr__ >> 0x10 & 0x7fff) == 0)) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
          if (((uint)__return_storage_ptr__ & 0xffff) == 0) {
            lVar45 = LZCOUNT(a) + 0x20;
          }
          else {
            lVar45 = LZCOUNT((int)uVar26);
          }
          if (b == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) {
            lVar28 = lVar33 + 0x20;
          }
          if (uVar5 == 0 && ((uint)__return_storage_ptr__ & 0xffff) == 0) {
            lVar45 = lVar28 + 0x40;
          }
          uVar19 = (uint)(lVar45 - 0xfU);
          uVar3 = uVar19 & 0x1f;
          uVar18 = 0x20 - uVar3;
          uVar2 = (uint)((lVar45 - 0xfU & 0xffffffff) >> 3) & 0xc;
          uVar16 = *(uint *)((int)local_68 + uVar2 + 0xc);
          uVar22 = *(uint *)((int)local_68 + uVar2 + 8);
          uVar1 = *(uint *)((int)local_68 + uVar2 + 4);
          in_r6 = (ulonglong)(uVar16 << uVar3);
          uVar50 = (ulonglong)(uVar22 << uVar3 | uVar16 >> (uVar18 & 0x3f));
          uVar5 = (ulonglong)(uVar1 << uVar3 | uVar22 >> (uVar18 & 0x3f));
          uVar26 = (ulonglong)(*(int *)((int)local_68 + uVar2) << uVar3 | uVar1 >> (uVar18 & 0x3f));
          local_50c = 1 - (uVar19 & 0xff);
        }
        if (uVar17 < 0x10000) {
                    /* Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u8 shift@[???] */
          if ((in__r7 & 0xffff) == 0) {
            lVar33 = LZCOUNT((int)in_r8) + 0x20;
          }
          else {
            lVar33 = LZCOUNT((int)uVar32);
          }
          if ((in_r9 & 0xffffffff) == 0) {
            lVar28 = LZCOUNT((int)in_r10) + 0x20;
          }
          else {
            lVar28 = LZCOUNT((int)in_r9);
          }
          if (in_r8 == 0 && (in__r7 & 0xffff) == 0) {
            lVar33 = lVar28 + 0x40;
          }
          uVar16 = (uint)(lVar33 - 0xfU);
          uVar1 = uVar16 & 0x1f;
          uVar19 = 0x20 - uVar1;
          uVar3 = (uint)((lVar33 - 0xfU & 0xffffffff) >> 3) & 0xc;
          local_50c = (uVar16 & 0xff) + local_50c + -1;
          uVar16 = *(uint *)((int)local_88 + uVar3 + 0xc);
          uVar17 = *(uint *)((int)local_88 + uVar3 + 8);
          uVar22 = *(uint *)((int)local_88 + uVar3 + 4);
          in_r10 = (ulonglong)(uVar16 << uVar1);
          in_r9 = (ulonglong)(uVar17 << uVar1 | uVar16 >> (uVar19 & 0x3f));
          in_r8 = (ulonglong)(uVar22 << uVar1 | uVar17 >> (uVar19 & 0x3f));
          uVar32 = (ulonglong)(*(int *)((int)local_88 + uVar3) << uVar1 | uVar22 >> (uVar19 & 0x3f))
          ;
        }
        goto LAB_0006cfb0;
      }
      puVar8 = local_478;
    }
    puVar8 = puVar8 + -8;
LAB_0006dfb8:
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)(*(uint *)(puVar8 + 8) | 0x7fff0000);
                    /* Unresolved local var: u1 round@[???]
                       Unresolved local var: u128 absResult@[???] */
  }
  local_50c = 0;
LAB_0006cfb0:
  uVar41 = (in_r8 & 0x1ffff) << 0xf | (in_r9 & 0xffffffff) >> 0x11;
  uVar10 = uVar32 | 0x10000;
  uVar38 = -uVar41 - 0x6219b7c;
  uVar44 = (uVar32 & 0x1ffff | 0x10000) << 0xf | (in_r8 & 0xffffffff) >> 0x11;
  uVar32 = uVar41 * (uVar38 & 0xffffffff) >> 0x20;
  uVar36 = 0x7504f333 - (uVar44 + (0xfffffffff9de6484 < uVar41));
  iVar31 = (int)uVar44;
  uVar46 = (longlong)iVar31 * (longlong)(int)uVar38;
  iVar35 = (int)in_r8;
  uVar11 = (uVar44 * (uVar38 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar46,uVar32);
  iVar29 = (int)uVar41;
  iVar15 = (int)uVar36;
  uVar46 = (uVar41 * (uVar36 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar29 * (longlong)iVar15,uVar46 + uVar32);
  uVar32 = uVar11 + uVar46;
  iVar13 = (int)((longlong)iVar31 * (longlong)iVar15) + (int)uVar32;
  uVar16 = -iVar13;
  uVar17 = -((uint)(iVar13 != 0) +
            (int)(uVar44 * (uVar36 & 0xffffffff) >> 0x20) + (uint)CARRY8(uVar11,uVar46) +
            (uint)CARRY8((longlong)iVar31 * (longlong)iVar15,uVar32));
  uVar32 = (ulonglong)uVar16 * (uVar38 & 0xffffffff) >> 0x20;
  uVar11 = (longlong)(int)uVar17 * (longlong)(int)uVar38;
  uVar46 = uVar11 + uVar32;
  uVar47 = ((ulonglong)uVar17 * (uVar38 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar11,uVar32);
  uVar38 = ((ulonglong)uVar16 * (uVar36 & 0xffffffff) >> 0x20) +
           (ulonglong)CARRY8((longlong)(int)uVar16 * (longlong)iVar15,uVar46);
  uVar11 = uVar47 + uVar38;
  uVar32 = (longlong)(int)uVar17 * (longlong)iVar15 + uVar11;
  uVar39 = (uVar32 & 0x7fffffff) << 1 |
           ((longlong)(int)uVar16 * (longlong)iVar15 + uVar46 & 0xffffffff) >> 0x1f;
  uVar11 = (((ulonglong)uVar17 * (uVar36 & 0xffffffff) >> 0x20) + (ulonglong)CARRY8(uVar47,uVar38) +
            (ulonglong)CARRY8((longlong)(int)uVar17 * (longlong)iVar15,uVar11) & 0x7fffffff) << 1 |
           (uVar32 & 0xffffffff) >> 0x1f;
  uVar32 = uVar39 * uVar41 >> 0x20;
  iVar13 = (int)uVar11;
  uVar46 = (uVar11 * uVar41 >> 0x20) + (ulonglong)CARRY8((longlong)iVar13 * (longlong)iVar29,uVar32)
  ;
  uVar38 = (uVar39 * uVar44 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar39 * (longlong)iVar31,
                  (longlong)iVar13 * (longlong)iVar29 + uVar32);
  uVar32 = uVar46 + uVar38;
  iVar15 = (int)((longlong)iVar13 * (longlong)iVar31) + (int)uVar32;
  uVar16 = -iVar15;
  uVar17 = -((uint)(iVar15 != 0) +
            (int)(uVar11 * uVar44 >> 0x20) + (uint)CARRY8(uVar46,uVar38) +
            (uint)CARRY8((longlong)iVar13 * (longlong)iVar31,uVar32));
  uVar32 = uVar39 * uVar16 >> 0x20;
  uVar36 = (longlong)iVar13 * (longlong)(int)uVar16 + uVar32;
  uVar47 = (longlong)(int)uVar39 * (longlong)(int)uVar17;
  uVar46 = (uVar11 * uVar16 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar16,uVar32);
  uVar49 = (uVar39 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar47,uVar36);
  uVar38 = uVar46 + uVar49;
  uVar32 = (longlong)iVar13 * (longlong)(int)uVar17 + uVar38;
  uVar39 = (uVar32 & 0x7fffffff) << 1 | (uVar47 + uVar36 & 0xffffffff) >> 0x1f;
  uVar11 = ((uVar11 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar46,uVar49) +
            (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar17,uVar38) & 0x7fffffff) << 1 |
           (uVar32 & 0xffffffff) >> 0x1f;
  uVar32 = uVar39 * uVar41 >> 0x20;
  iVar13 = (int)uVar11;
  uVar46 = (uVar11 * uVar41 >> 0x20) + (ulonglong)CARRY8((longlong)iVar13 * (longlong)iVar29,uVar32)
  ;
  uVar38 = (uVar39 * uVar44 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar39 * (longlong)iVar31,
                  (longlong)iVar13 * (longlong)iVar29 + uVar32);
  uVar32 = uVar46 + uVar38;
  iVar15 = (int)((longlong)iVar13 * (longlong)iVar31) + (int)uVar32;
  uVar16 = -iVar15;
  uVar17 = -((uint)(iVar15 != 0) +
            (int)(uVar11 * uVar44 >> 0x20) + (uint)CARRY8(uVar46,uVar38) +
            (uint)CARRY8((longlong)iVar13 * (longlong)iVar31,uVar32));
  uVar32 = uVar39 * uVar16 >> 0x20;
  uVar36 = (longlong)iVar13 * (longlong)(int)uVar16 + uVar32;
  uVar47 = (longlong)(int)uVar39 * (longlong)(int)uVar17;
  uVar46 = (uVar11 * uVar16 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar16,uVar32);
  uVar49 = (uVar39 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar47,uVar36);
  uVar38 = uVar46 + uVar49;
  uVar32 = (longlong)iVar13 * (longlong)(int)uVar17 + uVar38;
  uVar39 = (uVar32 & 0x7fffffff) << 1 | (uVar47 + uVar36 & 0xffffffff) >> 0x1f;
  uVar11 = ((uVar11 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar46,uVar49) +
            (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar17,uVar38) & 0x7fffffff) << 1 |
           (uVar32 & 0xffffffff) >> 0x1f;
  uVar32 = uVar39 * uVar41 >> 0x20;
  iVar13 = (int)uVar11;
  uVar46 = (uVar11 * uVar41 >> 0x20) + (ulonglong)CARRY8((longlong)iVar13 * (longlong)iVar29,uVar32)
  ;
  uVar38 = (uVar39 * uVar44 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar39 * (longlong)iVar31,
                  (longlong)iVar13 * (longlong)iVar29 + uVar32);
  uVar32 = uVar46 + uVar38;
  iVar15 = (int)((longlong)iVar13 * (longlong)iVar31) + (int)uVar32;
  uVar16 = -iVar15;
  uVar17 = -((uint)(iVar15 != 0) +
            (int)(uVar11 * uVar44 >> 0x20) + (uint)CARRY8(uVar46,uVar38) +
            (uint)CARRY8((longlong)iVar13 * (longlong)iVar31,uVar32));
  uVar32 = uVar39 * uVar16 >> 0x20;
  uVar36 = (longlong)iVar13 * (longlong)(int)uVar16 + uVar32;
  uVar47 = (longlong)(int)uVar39 * (longlong)(int)uVar17;
  uVar46 = (uVar11 * uVar16 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar16,uVar32);
  uVar49 = (uVar39 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar47,uVar36);
  uVar38 = uVar46 + uVar49;
  uVar32 = (longlong)iVar13 * (longlong)(int)uVar17 + uVar38;
  uVar39 = (uVar32 & 0x7fffffff) << 1 | (uVar47 + uVar36 & 0xffffffff) >> 0x1f;
  uVar11 = ((uVar11 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar46,uVar49) +
            (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar17,uVar38) & 0x7fffffff) << 1 |
           (uVar32 & 0xffffffff) >> 0x1f;
  uVar32 = uVar39 * uVar41 >> 0x20;
  iVar13 = (int)uVar11;
  lVar33 = (in_r10 & 0x1ffff) * 0x8000;
  uVar46 = (uVar11 * uVar41 >> 0x20) + (ulonglong)CARRY8((longlong)iVar13 * (longlong)iVar29,uVar32)
  ;
  uVar38 = (uVar39 * uVar44 >> 0x20) +
           (ulonglong)
           CARRY8((longlong)(int)uVar39 * (longlong)iVar31,
                  (longlong)iVar13 * (longlong)iVar29 + uVar32);
  uVar32 = uVar46 + uVar38;
  iVar15 = (int)((longlong)iVar13 * (longlong)iVar31) + (int)uVar32;
  uVar16 = -iVar15;
  uVar17 = -((uint)(iVar15 != 0) +
            (int)(uVar11 * uVar44 >> 0x20) + (uint)CARRY8(uVar46,uVar38) +
            (uint)CARRY8((longlong)iVar13 * (longlong)iVar31,uVar32));
  iVar15 = (int)in_r9;
  uVar32 = uVar39 * uVar16 >> 0x20;
  uVar36 = (longlong)iVar13 * (longlong)(int)uVar16 + uVar32;
  uVar47 = (longlong)(int)uVar39 * (longlong)(int)uVar17;
  uVar32 = (uVar11 * uVar16 >> 0x20) +
           (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar16,uVar32);
  uVar39 = (uVar39 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar47,uVar36);
  uVar46 = uVar32 + uVar39;
  uVar38 = (longlong)iVar13 * (longlong)(int)uVar17 + uVar46;
  uVar36 = (uVar38 & 0x7fffffff) << 1 | (uVar47 + uVar36 & 0xffffffff) >> 0x1f;
  uVar40 = uVar36 - 1;
  uVar37 = ((((uVar11 * uVar17 >> 0x20) + (ulonglong)CARRY8(uVar32,uVar39) +
              (ulonglong)CARRY8((longlong)iVar13 * (longlong)(int)uVar17,uVar46) & 0x7fffffff) << 1
            | (uVar38 & 0xffffffff) >> 0x1f) - 1) + (ulonglong)(uVar36 != 0);
                    /* Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???] */
  uVar38 = (uVar40 & 0xffffffff) * uVar41 >> 0x20;
  uVar49 = (in_r9 & 0x1ffff) << 0xf | (in_r10 & 0xffffffff) >> 0x11;
  uVar36 = (uVar37 & 0xffffffff) * uVar41 >> 0x20;
  iVar23 = (int)uVar40;
  uVar27 = (longlong)iVar23 * (longlong)iVar31;
  uVar25 = (longlong)iVar23 * (longlong)iVar29;
  iVar13 = (int)uVar37;
  uVar42 = (longlong)iVar13 * (longlong)iVar29;
  uVar39 = (uVar40 & 0xffffffff) * uVar44 >> 0x20;
  uVar32 = (ulonglong)CARRY8(uVar42,uVar27);
  uVar20 = uVar36 + uVar39 + (ulonglong)CARRY8(uVar42,uVar27);
  uVar21 = uVar20 + (longlong)iVar13 * (longlong)iVar31;
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???] */
  uVar46 = (uVar37 & 0xffffffff) * lVar33 >> 0x20;
  uVar24 = (longlong)iVar23 * (longlong)(int)uVar49;
  uVar34 = (longlong)iVar13 * (longlong)(int)lVar33;
  uVar47 = (uVar40 & 0xffffffff) * uVar49 >> 0x20;
  uVar11 = (ulonglong)CARRY8(uVar34,uVar24);
  uVar48 = uVar46 + uVar47 + (ulonglong)CARRY8(uVar34,uVar24);
  uVar46 = (ulonglong)(CARRY8(uVar47,uVar11) || CARRY8(uVar46,uVar47 + uVar11));
  uVar47 = (uVar37 & 0xffffffff) * uVar49 >> 0x20;
  uVar49 = (longlong)iVar13 * (longlong)(int)uVar49;
  uVar41 = uVar49 + uVar25;
  uVar11 = (ulonglong)CARRY8(uVar49,uVar25);
  uVar49 = uVar47 + uVar38 + (ulonglong)CARRY8(uVar49,uVar25);
  uVar38 = (ulonglong)(CARRY8(uVar38,uVar11) || CARRY8(uVar47,uVar38 + uVar11));
  uVar47 = uVar41 + uVar48;
  uVar11 = (ulonglong)CARRY8(uVar41,uVar48);
  uVar25 = uVar49 + uVar46 + (ulonglong)CARRY8(uVar41,uVar48);
  uVar11 = (ulonglong)(CARRY8(uVar46,uVar11) || CARRY8(uVar49,uVar46 + uVar11));
  uVar41 = uVar38 + uVar11;
  uVar34 = (ulonglong)CARRY8(uVar34 + uVar24,(uVar40 & 0xffffffff) * lVar33 >> 0x20);
  uVar49 = uVar25 + uVar42 + uVar27;
  uVar46 = (ulonglong)CARRY8(uVar25,uVar42 + uVar27);
  uVar24 = uVar41 + uVar46;
  lVar33 = uVar47 + uVar34;
  bVar52 = CARRY8(uVar49,(ulonglong)CARRY8(uVar47,uVar34));
  lVar45 = uVar49 + CARRY8(uVar47,uVar34);
  uVar49 = uVar24 + bVar52;
  lVar28 = uVar21 + uVar49;
  uVar47 = -lVar33;
  bVar51 = (ulonglong)-lVar45 < (ulonglong)(lVar33 != 0);
  uVar25 = -((ulonglong)(lVar33 != 0) + lVar45);
  uVar16 = -((uint)(lVar45 != 0 || bVar51) + (int)lVar28);
  uVar17 = -((uint)(lVar28 != 0 || (ulonglong)-lVar28 < (ulonglong)(lVar45 != 0 || bVar51)) +
            (uint)(CARRY8(uVar39,uVar32) || CARRY8(uVar36,uVar39 + uVar32)) +
            (int)((uVar37 & 0xffffffff) * uVar44 >> 0x20) +
            (uint)CARRY8(uVar20,(longlong)iVar13 * (longlong)iVar31) +
            (uint)CARRY8(uVar38,uVar11) + (uint)CARRY8(uVar41,uVar46) +
            (uint)CARRY8(uVar24,(ulonglong)bVar52) + (uint)CARRY8(uVar21,uVar49));
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r0@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???] */
  uVar46 = (uVar47 & 0xffffffff) * (uVar37 & 0xffffffff) >> 0x20;
  uVar34 = (longlong)(int)uVar47 * (longlong)iVar13;
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 r1@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product44@[???] */
  uVar49 = (ulonglong)uVar17 * (uVar40 & 0xffffffff) >> 0x20;
  uVar48 = (longlong)(int)uVar16 * (longlong)iVar13;
  uVar39 = (longlong)(int)uVar17 * (longlong)iVar23;
  uVar41 = (ulonglong)uVar16 * (uVar37 & 0xffffffff) >> 0x20;
  uVar32 = (ulonglong)CARRY8(uVar48,uVar39);
  uVar21 = uVar41 + uVar49 + (ulonglong)CARRY8(uVar48,uVar39);
  uVar20 = (longlong)(int)uVar25 * (longlong)iVar23;
  uVar24 = (ulonglong)(uint)((int)uVar21 + (int)((longlong)(int)uVar17 * (longlong)iVar13));
  uVar38 = (uVar25 & 0xffffffff) * (uVar40 & 0xffffffff) >> 0x20;
  uVar11 = (ulonglong)CARRY8(uVar34,uVar20);
  uVar44 = uVar46 + uVar38 + (ulonglong)CARRY8(uVar34,uVar20);
  uVar46 = (ulonglong)(CARRY8(uVar38,uVar11) || CARRY8(uVar46,uVar38 + uVar11));
  uVar38 = (uVar25 & 0xffffffff) * (uVar37 & 0xffffffff) >> 0x20;
  uVar25 = (longlong)(int)uVar25 * (longlong)iVar13;
  uVar36 = (ulonglong)uVar16 * (uVar40 & 0xffffffff) >> 0x20;
  uVar42 = (longlong)(int)uVar16 * (longlong)iVar23;
  uVar27 = uVar25 + uVar42;
  uVar11 = (ulonglong)CARRY8(uVar25,uVar42);
  uVar42 = uVar38 + uVar36 + (ulonglong)CARRY8(uVar25,uVar42);
  uVar38 = (ulonglong)(CARRY8(uVar36,uVar11) || CARRY8(uVar38,uVar36 + uVar11));
  uVar25 = uVar27 + uVar44;
  uVar11 = (ulonglong)CARRY8(uVar27,uVar44);
  uVar44 = uVar42 + uVar46 + (ulonglong)CARRY8(uVar27,uVar44);
  uVar36 = (ulonglong)(CARRY8(uVar46,uVar11) || CARRY8(uVar42,uVar46 + uVar11));
  uVar42 = uVar38 + uVar36;
  uVar27 = uVar44 + uVar48 + uVar39;
  uVar39 = (ulonglong)CARRY8(uVar44,uVar48 + uVar39);
  uVar44 = uVar42 + uVar39;
  uVar11 = (ulonglong)CARRY8(uVar34 + uVar20,(uVar47 & 0xffffffff) * (uVar40 & 0xffffffff) >> 0x20);
  uVar46 = uVar44 + uVar24;
  uVar47 = uVar25 + uVar11;
  bVar52 = CARRY8(uVar27,(ulonglong)CARRY8(uVar25,uVar11));
  uVar27 = uVar27 + CARRY8(uVar25,uVar11);
  uVar34 = uVar46 + bVar52;
  uVar20 = uVar47 - 2;
  uVar11 = (ulonglong)(1 < uVar47);
  bVar51 = uVar11 != 0 || CARRY8(uVar27,uVar11 - 1);
  uVar25 = (uVar27 - 1) + (ulonglong)(1 < uVar47);
  uVar11 = (ulonglong)bVar51;
  uVar22 = (int)uVar34 + -1 + (uint)bVar51;
                    /* Unresolved local var: u128 r1@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u128 sum2@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum3@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u128 sum5@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product22@[???] */
  uVar17 = (uint)CARRY8(uVar38,uVar36) + (uint)CARRY8(uVar42,uVar39) +
           (uint)(CARRY8(uVar49,uVar32) || CARRY8(uVar41,uVar49 + uVar32)) +
           (int)((ulonglong)uVar17 * (uVar37 & 0xffffffff) >> 0x20) +
           (uint)CARRY8(uVar21,(longlong)(int)uVar17 * (longlong)iVar13) +
           (uint)CARRY8(uVar44,uVar24) + (uint)CARRY8(uVar46,(ulonglong)bVar52) + -1 +
           (uint)(uVar11 != 0 || CARRY8(uVar34,uVar11 - 1));
  uVar21 = (uVar50 & 0x3fffffff) << 2 | (in_r6 & 0xffffffff) >> 0x1e;
  lVar33 = (in_r6 & 0x3fffffff) * 4;
  uVar11 = (uVar20 & 0xffffffff) * uVar21 >> 0x20;
  iVar29 = (int)uVar20;
  uVar41 = (uVar26 & 0x3fffffff) << 2 | (uVar5 & 0xffffffff) >> 0x1e | 0x40000;
  iVar31 = (int)uVar25;
  uVar46 = (uVar25 & 0xffffffff) * lVar33 >> 0x20;
  uVar16 = (uint)((uVar5 & 0xffffffff) << 2) | (uint)((uVar50 & 0xffffffff) >> 0x1e);
  iVar23 = (int)lVar33;
  iVar43 = (int)uVar21;
  uVar36 = (longlong)iVar31 * (longlong)iVar43;
  bVar52 = CARRY8((longlong)iVar29 * (longlong)iVar43,(longlong)iVar31 * (longlong)iVar23);
  uVar26 = (ulonglong)bVar52;
  uVar5 = (ulonglong)(CARRY8(uVar46,uVar26) || CARRY8(uVar11,uVar46 + uVar26));
  uVar38 = (longlong)iVar29 * (longlong)(int)uVar16;
  uVar47 = uVar38 + uVar36;
  uVar50 = (uVar25 & 0xffffffff) * uVar21 >> 0x20;
  uVar32 = (uVar20 & 0xffffffff) * (ulonglong)uVar16 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar38,uVar36);
  bVar51 = CARRY8(uVar50,uVar26) || CARRY8(uVar32,uVar50 + uVar26);
  uVar38 = uVar32 + uVar50 + (ulonglong)CARRY8(uVar38,uVar36);
  uVar50 = (uVar20 & 0xffffffff) * uVar41 >> 0x20;
  iVar13 = (int)uVar41;
  uVar36 = (longlong)iVar29 * (longlong)iVar13;
  uVar24 = (longlong)(int)uVar22 * (longlong)iVar23;
  uVar32 = (ulonglong)uVar22 * lVar33 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar47,uVar24);
  bVar53 = CARRY8(uVar32,uVar26) || CARRY8(uVar38,uVar32 + uVar26);
  uVar49 = uVar38 + uVar32 + (ulonglong)CARRY8(uVar47,uVar24);
  uVar38 = (longlong)iVar31 * (longlong)(int)uVar16;
  uVar39 = uVar36 + uVar38;
  uVar32 = (uVar25 & 0xffffffff) * (ulonglong)uVar16 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar36,uVar38);
  uVar36 = uVar50 + uVar32 + (ulonglong)CARRY8(uVar36,uVar38);
  uVar50 = (ulonglong)(CARRY8(uVar32,uVar26) || CARRY8(uVar50,uVar32 + uVar26));
  uVar38 = (longlong)iVar23 * (longlong)(int)uVar17;
  uVar20 = uVar39 + uVar38;
  uVar32 = lVar33 * (ulonglong)uVar17 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar39,uVar38);
  uVar39 = uVar36 + uVar32 + (ulonglong)CARRY8(uVar39,uVar38);
  uVar32 = (ulonglong)(CARRY8(uVar32,uVar26) || CARRY8(uVar36,uVar32 + uVar26));
  uVar36 = uVar50 + uVar32;
  uVar37 = (longlong)(int)uVar22 * (longlong)iVar43;
  uVar38 = uVar22 * uVar21 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar20,uVar37);
  uVar27 = uVar39 + uVar38 + (ulonglong)CARRY8(uVar20,uVar37);
  uVar26 = (ulonglong)(CARRY8(uVar38,uVar26) || CARRY8(uVar39,uVar38 + uVar26));
  uVar44 = uVar36 + uVar26;
  uVar34 = (ulonglong)CARRY8(uVar50,uVar32) + (ulonglong)CARRY8(uVar36,uVar26);
  uVar50 = (longlong)(int)uVar22 * (longlong)iVar13;
  uVar32 = (longlong)(int)uVar16 * (longlong)(int)uVar17;
  uVar48 = uVar50 + uVar32;
  uVar36 = uVar22 * uVar41 >> 0x20;
  uVar39 = (ulonglong)uVar16 * (ulonglong)uVar17 >> 0x20;
  uVar26 = (ulonglong)CARRY8(uVar50,uVar32);
  uVar42 = uVar36 + uVar39 + (ulonglong)CARRY8(uVar50,uVar32);
  bVar52 = CARRY8(uVar47 + uVar24,uVar11 + uVar46 + (ulonglong)bVar52);
  uVar50 = (ulonglong)bVar52;
  bVar54 = CARRY8(uVar5,uVar50) || CARRY8(uVar49,uVar5 + uVar50);
  bVar52 = CARRY8(uVar49 + uVar5 + (ulonglong)bVar52,uVar20 + uVar37);
  uVar11 = (longlong)iVar31 * (longlong)iVar13;
  uVar37 = (ulonglong)CARRY8((ulonglong)bVar54,(ulonglong)bVar52);
  uVar46 = (longlong)iVar43 * (longlong)(int)uVar17;
  uVar40 = (ulonglong)((uint)bVar54 + (uint)bVar52);
  uVar24 = uVar46 + uVar11;
  uVar5 = (uVar25 & 0xffffffff) * uVar41 >> 0x20;
  uVar32 = uVar21 * uVar17 >> 0x20;
  uVar50 = (ulonglong)CARRY8(uVar46,uVar11);
  uVar38 = uVar32 + uVar5 + (ulonglong)CARRY8(uVar46,uVar11);
  uVar11 = (ulonglong)uVar22 * (ulonglong)uVar16 >> 0x20;
  uVar20 = (ulonglong)CARRY8((ulonglong)bVar51,(ulonglong)bVar53);
  uVar49 = (ulonglong)((uint)bVar51 + (uint)bVar53);
  uVar47 = (longlong)(int)uVar22 * (longlong)(int)uVar16;
  uVar46 = (ulonglong)(CARRY8(uVar5,uVar50) || CARRY8(uVar32,uVar5 + uVar50));
  uVar32 = uVar24 + uVar47;
  uVar50 = (ulonglong)CARRY8(uVar24,uVar47);
  uVar5 = uVar38 + uVar11 + (ulonglong)CARRY8(uVar24,uVar47);
  uVar38 = (ulonglong)(CARRY8(uVar11,uVar50) || CARRY8(uVar38,uVar11 + uVar50));
  uVar25 = uVar46 + uVar38;
  uVar11 = uVar25 + iVar13 * uVar17;
  uVar47 = uVar32 + uVar49;
  uVar50 = (ulonglong)CARRY8(uVar32,uVar49);
  bVar52 = CARRY8(uVar20,uVar50) || CARRY8(uVar5,uVar20 + uVar50);
  uVar32 = uVar5 + uVar20 + (ulonglong)CARRY8(uVar32,uVar49);
  uVar21 = uVar11 + bVar52;
  uVar50 = (ulonglong)CARRY8(uVar32,uVar48);
  uVar24 = uVar21 + uVar42 + (ulonglong)CARRY8(uVar32,uVar48);
  uVar20 = uVar47 + uVar27;
  uVar5 = (ulonglong)CARRY8(uVar47,uVar27);
  bVar51 = CARRY8(uVar44,uVar5) || CARRY8(uVar32 + uVar48,uVar44 + uVar5);
  uVar49 = uVar32 + uVar48 + uVar44 + (ulonglong)CARRY8(uVar47,uVar27);
  uVar5 = (ulonglong)bVar51;
  uVar27 = uVar24 + uVar34 + (ulonglong)bVar51;
  uVar47 = uVar20 + uVar40;
  uVar32 = (ulonglong)CARRY8(uVar20,uVar40);
  bVar51 = CARRY8(uVar37,uVar32) || CARRY8(uVar49,uVar37 + uVar32);
  uVar32 = uVar49 + uVar37 + (ulonglong)CARRY8(uVar20,uVar40);
  uVar49 = uVar27 + bVar51;
  uVar26 = (ulonglong)CARRY8(uVar46,uVar38) + (uVar41 * uVar17 >> 0x20) +
           (ulonglong)CARRY8(uVar25,(ulonglong)(iVar13 * uVar17)) +
           (ulonglong)CARRY8(uVar11,(ulonglong)bVar52) +
           (ulonglong)(CARRY8(uVar39,uVar26) || CARRY8(uVar36,uVar39 + uVar26)) +
           (ulonglong)(CARRY8(uVar42,uVar50) || CARRY8(uVar21,uVar42 + uVar50)) +
           (ulonglong)(CARRY8(uVar34,uVar5) || CARRY8(uVar24,uVar34 + uVar5)) +
           (ulonglong)CARRY8(uVar27,(ulonglong)bVar51);
  uVar6 = local_50c + (uVar30 - uVar6);
  iVar13 = (int)in_r10;
  if (uVar49 == 0 && uVar26 == 0x20000 || (int)((uVar26 & 0xffffffff) >> 0x11) != 0) {
                    /* Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u64 product11@[???]
                       Unresolved local var: u64 product12@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u128 sum6@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product21@[???]
                       Unresolved local var: u64 product22@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product44@[???]
                       Unresolved local var: u64 product42@[???] */
    uVar47 = (uVar32 & 1) << 0x1f | (uVar47 & 0xffffffff) >> 1;
    uVar32 = (uVar49 & 1) << 0x1f | (uVar32 & 0xffffffff) >> 1;
    iVar29 = (int)uVar47;
    uVar36 = (longlong)iVar29 * (longlong)iVar15;
    uVar49 = (uVar26 & 1) << 0x1f | (uVar49 & 0xffffffff) >> 1;
    uVar26 = (uVar26 & 0xffffffff) >> 1;
    uVar11 = uVar32 * (in_r10 & 0xffffffff) >> 0x20;
    uVar46 = uVar47 * (in_r9 & 0xffffffff) >> 0x20;
    iVar23 = (int)uVar32;
    uVar38 = (longlong)iVar23 * (longlong)iVar13;
    uVar50 = (ulonglong)CARRY8(uVar38,uVar36);
    uVar21 = uVar11 + uVar46 + (ulonglong)CARRY8(uVar38,uVar36);
    uVar41 = (longlong)(int)uVar49 * (longlong)iVar13;
    uVar20 = uVar41 + (longlong)iVar23 * (longlong)iVar15;
    uVar39 = uVar20 + (longlong)iVar29 * (longlong)iVar35;
    uVar5 = uVar47 * (in_r10 & 0xffffffff) >> 0x20;
    lVar12 = uVar38 + uVar36 + uVar5;
    lVar14 = (longlong)iVar29 * (longlong)iVar13;
    uVar5 = (ulonglong)CARRY8(uVar38 + uVar36,uVar5);
    uVar36 = (ulonglong)(uint)((int)uVar21 + (int)uVar39);
    lVar33 = uVar5 + uVar36;
    lVar28 = (ulonglong)(lVar14 != 0) + lVar12;
    bVar52 = (ulonglong)-lVar12 < (ulonglong)(lVar14 != 0);
    lVar45 = (ulonglong)(lVar12 != 0 || bVar52) + lVar33;
    uVar38 = (ulonglong)uVar6;
    uVar50 = (in_r6 & 0xffff) * 0x10000 -
             ((ulonglong)
              (uint)(iVar29 * (int)uVar10 + iVar13 * (int)uVar26 + iVar15 * (int)uVar49 +
                    iVar23 * iVar35) +
              (ulonglong)
              ((uint)(CARRY8(uVar46,uVar50) || CARRY8(uVar11,uVar46 + uVar50)) +
               (int)(uVar49 * (in_r10 & 0xffffffff) >> 0x20) +
               (int)(uVar32 * (in_r9 & 0xffffffff) >> 0x20) +
               (uint)CARRY8(uVar41,(longlong)iVar23 * (longlong)iVar15) +
               (int)(uVar47 * (in_r8 & 0xffffffff) >> 0x20) +
               (uint)CARRY8(uVar20,(longlong)iVar29 * (longlong)iVar35) +
              (uint)CARRY8(uVar21,uVar39)) + (ulonglong)CARRY8(uVar5,uVar36) +
             (ulonglong)(lVar33 != 0 || (ulonglong)-lVar33 < (ulonglong)(lVar12 != 0 || bVar52)));
  }
  else {
                    /* Unresolved local var: u64 Word_LoMask@[???]
                       Unresolved local var: u64 Word_HiMask@[???]
                       Unresolved local var: u64 Word_FullMask@[???]
                       Unresolved local var: u64 product31@[???]
                       Unresolved local var: u64 product32@[???]
                       Unresolved local var: u128 sum1@[???]
                       Unresolved local var: u64 product41@[???]
                       Unresolved local var: u64 product34@[???]
                       Unresolved local var: u64 product13@[???]
                       Unresolved local var: u64 product33@[???]
                       Unresolved local var: u64 product43@[???]
                       Unresolved local var: u64 product42@[???]
                       Unresolved local var: u64 product14@[???]
                       Unresolved local var: u64 product23@[???]
                       Unresolved local var: u64 product24@[???]
                       Unresolved local var: u64 product44@[???] */
    iVar29 = (int)uVar32;
    iVar23 = (int)uVar47;
    uVar24 = (longlong)iVar29 * (longlong)iVar13;
    uVar11 = (uVar32 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20;
    uVar46 = (uVar47 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20;
    uVar38 = (longlong)iVar23 * (longlong)iVar15;
    uVar50 = (ulonglong)CARRY8(uVar24,uVar38);
    uVar36 = uVar11 + uVar46 + (ulonglong)CARRY8(uVar24,uVar38);
    uVar21 = (longlong)iVar23 * (longlong)iVar35 + (ulonglong)(uint)(iVar29 * iVar15);
    uVar39 = (longlong)(int)uVar49 * (longlong)iVar13;
    uVar41 = uVar21 + uVar39;
    uVar20 = (ulonglong)(uint)((int)uVar36 + (int)uVar41);
    lVar14 = (longlong)iVar23 * (longlong)iVar13;
    uVar5 = (uVar47 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20;
    lVar12 = uVar24 + uVar38 + uVar5;
    uVar5 = (ulonglong)CARRY8(uVar24 + uVar38,uVar5);
    lVar33 = uVar5 + uVar20;
    lVar28 = (ulonglong)(lVar14 != 0) + lVar12;
    bVar52 = (ulonglong)-lVar12 < (ulonglong)(lVar14 != 0);
    lVar45 = (ulonglong)(lVar12 != 0 || bVar52) + lVar33;
    uVar50 = (in_r6 & 0x7fff) * 0x20000 -
             ((ulonglong)
              ((uint)(CARRY8(uVar46,uVar50) || CARRY8(uVar11,uVar46 + uVar50)) +
               (int)((uVar47 & 0xffffffff) * (in_r8 & 0xffffffff) >> 0x20) +
               (int)((uVar32 & 0xffffffff) * (in_r9 & 0xffffffff) >> 0x20) +
               (uint)CARRY8((longlong)iVar23 * (longlong)iVar35,(ulonglong)(uint)(iVar29 * iVar15))
               + (int)((uVar49 & 0xffffffff) * (in_r10 & 0xffffffff) >> 0x20) +
               (uint)CARRY8(uVar21,uVar39) + (uint)CARRY8(uVar36,uVar41)) +
              (ulonglong)CARRY8(uVar5,uVar20) +
              (ulonglong)
              (uint)(iVar13 * (int)uVar26 + iVar23 * (int)uVar10 + iVar29 * iVar35 +
                    iVar15 * (int)uVar49) +
             (ulonglong)(lVar33 != 0 || (ulonglong)-lVar33 < (ulonglong)(lVar12 != 0 || bVar52)));
    uVar38 = (ulonglong)uVar6 - 1;
    uVar6 = (uint)uVar38;
  }
  if (0x3fff < (int)uVar6) {
    puVar8 = local_460;
    goto LAB_0006dfb8;
  }
  uVar11 = -lVar14;
  uVar5 = -lVar28;
  if (-0x3fff < (int)uVar38) {
                    /* Unresolved local var: u1 round@[???]
                       Unresolved local var: u128 absResult@[???] */
    puVar7 = local_398;
    goto LAB_0006e110;
  }
  uVar46 = in_r8 & 0xffffffff;
  if ((uVar38 + 0x3fff & 0xffffffff) != 0) {
                    /* Unresolved local var: u7 shiftAmount@[???]
                       Unresolved local var: bool shouldRound@[???]
                       Unresolved local var: u128 roundedQuotient@[???]
                       Unresolved local var: u128 denormQuotient@[???] */
    uVar38 = 2 - uVar38;
    if ((uVar38 & 0x7f) < 0x71) {
      return (compiler_rt_f128__struct_0_Abi__struct_1 *)
             (*(uint *)((int)local_3b8 - ((uint)((uVar38 & 0xffffffff) >> 3) & 0xc)) >>
              ((uint)uVar38 & 0x1f) & 0xffff | uVar4);
    }
    puVar7 = local_3f8;
LAB_0006e240:
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)*puVar7;
  }
  uVar36 = (uVar50 & 0x7fffffff) << 1 | (-lVar45 & 0xffffffffU) >> 0x1f;
  uVar38 = (-lVar45 & 0x7fffffffU) << 1 | (uVar5 & 0xffffffff) >> 0x1f;
  uVar50 = 1;
  if (uVar10 < uVar36) {
    if (uVar38 <= uVar46) goto LAB_0006e530;
LAB_0006e28c:
    uVar39 = (uVar11 & 0xffffffff) >> 0x1f;
    uVar41 = (uVar11 & 0x7fffffff) << 1;
    uVar11 = 1;
    if (uVar36 != uVar10) goto LAB_0006e540;
LAB_0006e298:
    uVar50 = uVar11;
    uVar39 = (uVar5 & 0x7fffffff) << 1 | uVar39;
    if (uVar41 <= (in_r10 & 0xffffffff)) goto LAB_0006e554;
LAB_0006e2a8:
    uVar5 = 1;
    bVar52 = uVar39 == (in_r9 & 0xffffffff);
    if (uVar39 <= (in_r9 & 0xffffffff)) goto LAB_0006e564;
LAB_0006e2b4:
    uVar11 = 1;
  }
  else {
    uVar50 = 0;
    if (uVar46 < uVar38) goto LAB_0006e28c;
LAB_0006e530:
    uVar39 = (uVar11 & 0xffffffff) >> 0x1f;
    uVar41 = (uVar11 & 0x7fffffff) << 1;
    uVar11 = 0;
    if (uVar36 == uVar10) goto LAB_0006e298;
LAB_0006e540:
    uVar39 = (uVar5 & 0x7fffffff) << 1 | uVar39;
    if ((in_r10 & 0xffffffff) < uVar41) goto LAB_0006e2a8;
LAB_0006e554:
    uVar5 = 0;
    bVar52 = uVar39 == (in_r9 & 0xffffffff);
    if ((in_r9 & 0xffffffff) < uVar39) goto LAB_0006e2b4;
LAB_0006e564:
    uVar11 = 0;
  }
  if (!bVar52) {
    uVar5 = uVar11;
  }
  if (uVar38 != uVar46 || uVar36 != uVar10) {
    uVar5 = uVar50;
  }
  uVar50 = (ulonglong)CARRY8(uVar32,(ulonglong)CARRY8(uVar47,uVar5));
  uVar26 = (uVar26 & 0xffff) + (ulonglong)CARRY8(uVar49,uVar50);
  if ((uVar49 + uVar50 == 0 && uVar26 == 0x10000) || (0xffff < uVar26)) {
    return (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar4 | 0x10000);
  }
  puVar7 = local_438;
LAB_0006e110:
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)*puVar7;
}

