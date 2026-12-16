
/* WARNING: Removing unreachable block (ram,0x000800fc) */

f32 __trunctfsf2(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  ulonglong in_r4;
  uint uVar10;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong uVar11;
  uint uVar12;
  ulonglong uVar13;
  uint uVar14;
  uint uVar15;
  bool bVar16;
  uint local_48 [18];
  
                    /* Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 result@[???] */
  uVar12 = (uint)a & 0x7fffffff;
  if (uVar12 + 0xbf810000 <= uVar12 + 0xc07f0000) {
    if ((in_r5 & 0xffffffff) != 0) {
      in_r6 = in_r5;
    }
    bVar16 = 0x7fff0000 < uVar12;
    if ((uVar12 ^ 0x7fff0000) == 0) {
      bVar16 = in_r4 != 0;
      if (in_r4 == 0) goto LAB_00080044;
LAB_000800c0:
      if (!bVar16) goto LAB_000800cc;
    }
    else {
      if (in_r4 != 0 || (uVar12 ^ 0x7fff0000) != 0) goto LAB_000800c0;
LAB_00080044:
      if (in_r6 == 0) {
LAB_000800cc:
        uVar13 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
        bVar16 = true;
        if (uVar13 < 0x407f) {
          bVar16 = false;
          if (uVar12 != 0x407effff || in_r4 != 0xffffffffffffffff) goto LAB_00080114;
        }
        else if (uVar12 != 0x407effff || in_r4 != 0xffffffffffffffff) {
LAB_00080114:
          uVar12 = 0x7f800000;
          if (bVar16) goto LAB_00080294;
        }
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar11 = 0x3f81 - uVar13;
        uVar12 = 0;
        if ((uVar11 & 0xffffffff) < 0x71) {
                    /* Unresolved local var: u128 roundBits@[???]
                       Unresolved local var: u128 sticky@[???] */
          uVar8 = (uint)((uVar13 - 1 & 0xffffffff) >> 3) & 0xc;
          uVar5 = (uint)(uVar13 - 1) & 0x1f;
          uVar12 = *(uint *)((int)local_48 + uVar8 + 0x18);
          uVar10 = *(uint *)((int)local_48 + uVar8 + 0x14);
          uVar1 = *(uint *)((int)local_48 + uVar8 + 0x1c);
          iVar9 = -((uint)((uVar11 & 0xffffffff) >> 3) & 0xc);
          uVar2 = *(uint *)((int)local_48 + iVar9 + 8);
          uVar7 = (uint)uVar11 & 0x1f;
          uVar3 = *(uint *)((int)local_48 + iVar9 + 4);
          uVar14 = 0x20 - uVar7;
          uVar6 = *(uint *)((int)local_48 + iVar9) << (uVar14 & 0x3f) | uVar3 >> uVar7;
          uVar3 = uVar3 << (uVar14 & 0x3f) | uVar2 >> uVar7;
          uVar15 = uVar6 & 0x1ffffff;
          uVar10 = uVar2 << (uVar14 & 0x3f) | *(uint *)((int)local_48 + iVar9 + 0xc) >> uVar7 |
                   (uint)((uVar1 << uVar5 != 0 ||
                          (uVar10 << uVar5 != 0 || uVar12 >> (0x20 - uVar5 & 0x3f) != 0)) ||
                         ((uVar12 | *(uint *)((int)local_48 + uVar8 + 0x10)) << uVar5 != 0 ||
                         (uVar1 | uVar10) >> (0x20 - uVar5 & 0x3f) != 0));
          uVar12 = uVar3;
          if (uVar3 == 0) {
            uVar12 = uVar10;
          }
          uVar6 = uVar6 >> 0x19;
          bVar16 = uVar12 == 0;
          if (uVar15 != 0x1000000) {
            bVar16 = uVar15 < 0x1000001;
          }
          uVar12 = (*(uint *)((int)local_48 + iVar9) >> uVar7) << 7 | uVar6;
          if (bVar16) {
            if ((uVar10 == 0 && uVar15 == 0x1000000) && uVar3 == 0) {
              uVar12 = (uVar6 & 1) + uVar12;
            }
          }
          else {
            uVar12 = uVar12 + 1;
          }
        }
        goto LAB_00080294;
      }
    }
    uVar12 = ((uint)a & 0x7fff) << 7 | (uint)((in_r4 & 0xffffffff) >> 0x19) | 0x7fc00000;
    goto LAB_00080294;
  }
                    /* Unresolved local var: u128 roundBits@[???] */
  bVar16 = in_r5 != 0;
  uVar13 = in_r4 & 0x1ffffff;
  if ((in_r5 & 0xffffffff) == 0) {
    bVar16 = in_r6 != 0;
    if (0x1000000 < uVar13) goto LAB_0007ffd0;
LAB_00080070:
    bVar4 = false;
    uVar10 = (uint)((in_r4 & 0xffffffff) >> 0x19);
    if (uVar13 != 0x1000000) goto LAB_00080084;
LAB_0007ffe0:
    uVar10 = (int)a << 7 | uVar10;
  }
  else {
    if (uVar13 < 0x1000001) goto LAB_00080070;
LAB_0007ffd0:
    bVar4 = true;
    uVar10 = (uint)((in_r4 & 0xffffffff) >> 0x19);
    if (uVar13 == 0x1000000) goto LAB_0007ffe0;
LAB_00080084:
    uVar10 = (int)a << 7 | uVar10;
    bVar16 = bVar4;
  }
  if (bVar16) {
    uVar12 = uVar10 + 0x40000001;
  }
  else {
    uVar12 = uVar10 + 0x40000000;
    if ((in_r6 == 0 && uVar13 == 0x1000000) && in_r5 == 0) {
      uVar12 = uVar12 + (uVar10 & 1);
    }
  }
LAB_00080294:
  return (f32)(uVar12 | (uint)a & 0x80000000);
}

