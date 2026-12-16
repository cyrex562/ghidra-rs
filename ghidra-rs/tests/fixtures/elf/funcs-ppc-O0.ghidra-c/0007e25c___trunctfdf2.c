
f64 __trunctfdf2(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  ulonglong in_r4;
  ulonglong in_r5;
  uint uVar9;
  ulonglong in_r6;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  uint uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  bool bVar16;
  uint local_48 [18];
  
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar1 = (uint)a & 0x7fffffff;
  if (uVar1 + 0xc3ff0000 < uVar1 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar14 = in_r5 & 0xfffffff;
    uVar15 = (in_r5 & 0xffffffff) >> 0x1c;
    bVar16 = in_r6 != 0;
    if (uVar14 != 0x8000000) {
      bVar16 = 0x8000000 < uVar14;
    }
    uVar12 = (int)a << 4 | (uint)((in_r4 & 0xffffffff) >> 0x1c);
    uVar10 = (in_r4 & 0xfffffff) << 4 | uVar15;
    if (bVar16) {
      in_r4 = 0x40000000;
      uVar12 = uVar12 + 0x40000000 + (uint)(0xfffffffffffffffe < uVar10);
      goto LAB_0007e3dc;
    }
    in_r4 = in_r6 | uVar14 ^ 0x8000000;
    uVar12 = uVar12 + 0x40000000;
    if (in_r4 != 0) goto LAB_0007e3dc;
    in_r4 = uVar15 & 1;
    bVar16 = CARRY8(uVar10,in_r4);
LAB_0007e370:
    uVar12 = uVar12 + bVar16;
  }
  else {
    if ((in_r5 & 0xffffffff) != 0) {
      in_r6 = in_r5;
    }
    bVar16 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar16 = in_r4 != 0;
      if (in_r4 == 0) goto LAB_0007e334;
LAB_0007e384:
      if (!bVar16) goto LAB_0007e390;
    }
    else {
      if (in_r4 != 0 || (uVar1 ^ 0x7fff0000) != 0) goto LAB_0007e384;
LAB_0007e334:
      if (in_r6 == 0) {
LAB_0007e390:
        uVar15 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
        uVar12 = 0x7ff00000;
        if ((uVar1 != 0x43feffff || in_r4 != 0xffffffffffffffff) && 0x43fe < uVar15)
        goto LAB_0007e3dc;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar14 = 0x3c01 - uVar15;
        uVar12 = 0;
        if (0x70 < (uVar14 & 0xffffffff)) goto LAB_0007e3dc;
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar7 = (uint)((uVar15 - 1 & 0xffffffff) >> 3) & 0xc;
        uVar5 = (uint)(uVar15 - 1) & 0x1f;
        uVar1 = *(uint *)((int)local_48 + uVar7 + 0x18);
        uVar12 = *(uint *)((int)local_48 + uVar7 + 0x14);
        uVar2 = *(uint *)((int)local_48 + uVar7 + 0x1c);
        iVar8 = -((uint)((uVar14 & 0xffffffff) >> 3) & 0xc);
        uVar9 = (uint)uVar14 & 0x1f;
        uVar3 = *(uint *)((int)local_48 + iVar8 + 8);
        uVar4 = *(uint *)((int)local_48 + iVar8 + 4);
        uVar13 = 0x20 - uVar9;
        uVar6 = uVar4 << (uVar13 & 0x3f) | uVar3 >> uVar9;
        in_r4 = 0x8000000;
        uVar14 = (ulonglong)uVar6 & 0xfffffff;
        uVar4 = *(uint *)((int)local_48 + iVar8) << (uVar13 & 0x3f) | uVar4 >> uVar9;
        bVar16 = uVar14 < 0x8000001;
        uVar10 = (ulonglong)
                 (uVar3 << (uVar13 & 0x3f) | *(uint *)((int)local_48 + iVar8 + 0xc) >> uVar9) |
                 (ulonglong)
                 ((uVar2 << uVar5 != 0 ||
                  (uVar12 << uVar5 != 0 || uVar1 >> (0x20 - uVar5 & 0x3f) != 0)) ||
                 ((uVar1 | *(uint *)((int)local_48 + uVar7 + 0x10)) << uVar5 != 0 ||
                 (uVar2 | uVar12) >> (0x20 - uVar5 & 0x3f) != 0));
        uVar15 = (ulonglong)(uVar6 >> 0x1c);
        if (uVar14 == 0x8000000) {
          bVar16 = (int)uVar10 == 0;
        }
        uVar11 = ((ulonglong)uVar4 & 0xfffffff) << 4 | uVar15;
        uVar12 = (*(uint *)((int)local_48 + iVar8) >> uVar9) << 4 | uVar4 >> 0x1c;
        if (bVar16) {
          in_r4 = uVar10 | uVar14 ^ 0x8000000;
          if (in_r4 != 0) goto LAB_0007e3dc;
          in_r4 = uVar15 & 1;
          bVar16 = CARRY8(in_r4,uVar11);
        }
        else {
          bVar16 = 0xfffffffffffffffe < uVar11;
        }
        goto LAB_0007e370;
      }
    }
    uVar12 = ((uint)a & 0x7fff) << 4 | (uint)((in_r4 & 0xffffffff) >> 0x1c) | 0x7ff80000;
  }
LAB_0007e3dc:
  return (f64)CONCAT44(uVar12 | (uint)a & 0x80000000,(int)in_r4);
}

