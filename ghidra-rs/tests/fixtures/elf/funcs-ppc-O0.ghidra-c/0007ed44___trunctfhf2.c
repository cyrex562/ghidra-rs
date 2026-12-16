
/* WARNING: Removing unreachable block (ram,0x0007eec0) */

u16 __trunctfhf2(compiler_rt_f128__struct_0_Abi__struct_1 *a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int in__r4;
  int in__r5;
  uint uVar11;
  int in__r6;
  uint uVar12;
  ulonglong uVar13;
  uint uVar14;
  short sVar16;
  ulonglong uVar15;
  ushort uVar17;
  uint uVar18;
  uint local_48 [18];
  
                    /* Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???] */
  uVar2 = (uint)a & 0x7fffffff;
  if (uVar2 + 0xbff10000 <= uVar2 + 0xc00f0000) {
    if (in__r5 != 0) {
      in__r6 = in__r5;
    }
    bVar1 = 0x7fff0000 < uVar2;
    if ((uVar2 ^ 0x7fff0000) == 0) {
      bVar1 = in__r4 != 0;
      if (in__r4 != 0) goto LAB_0007ee84;
LAB_0007ee1c:
      if (in__r6 == 0) goto LAB_0007ee90;
    }
    else {
      if (in__r4 == 0 && (uVar2 ^ 0x7fff0000) == 0) goto LAB_0007ee1c;
LAB_0007ee84:
      if (!bVar1) {
LAB_0007ee90:
        uVar15 = (ulonglong)((uint)a >> 0x10) & 0x7fff;
        bVar1 = true;
        if (uVar15 < 0x400f) {
          bVar1 = false;
          if (uVar2 != 0x400effff || in__r4 != -1) goto LAB_0007eed8;
        }
        else if (uVar2 != 0x400effff || in__r4 != -1) {
LAB_0007eed8:
          uVar17 = 0x7c00;
          if (bVar1) goto LAB_0007f084;
        }
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar13 = 0x3ff1 - uVar15;
        uVar17 = 0;
        if (0x70 < (uVar13 & 0xffffffff)) goto LAB_0007f084;
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar10 = (uint)(uVar15 + 0xf >> 3) & 0xc;
        uVar2 = *(uint *)((int)local_48 + uVar10 + 0x18);
        uVar14 = *(uint *)((int)local_48 + uVar10 + 0x14);
        uVar3 = *(uint *)((int)local_48 + uVar10 + 0x1c);
        iVar6 = -((uint)((uVar13 & 0xffffffff) >> 3) & 0xc);
        uVar11 = (uint)(uVar15 + 0xf) & 0x1f;
        uVar9 = (uint)uVar13 & 0x1f;
        uVar4 = *(uint *)((int)local_48 + iVar6 + 4);
        uVar5 = *(uint *)((int)local_48 + iVar6 + 8);
        uVar18 = 0x20 - uVar9;
        uVar7 = *(uint *)((int)local_48 + iVar6) >> uVar9;
        uVar8 = uVar4 << (uVar18 & 0x3f) | uVar5 >> uVar9;
        uVar12 = uVar7 & 0x3f;
        uVar14 = uVar5 << (uVar18 & 0x3f) | *(uint *)((int)local_48 + iVar6 + 0xc) >> uVar9 |
                 (uint)((uVar3 << uVar11 != 0 ||
                        (uVar14 << uVar11 != 0 || uVar2 >> (0x20 - uVar11 & 0x3f) != 0)) ||
                       ((uVar2 | *(uint *)((int)local_48 + uVar10 + 0x10)) << uVar11 != 0 ||
                       (uVar3 | uVar14) >> (0x20 - uVar11 & 0x3f) != 0));
        uVar2 = uVar8;
        if (uVar8 == 0) {
          uVar2 = uVar14;
        }
        uVar4 = uVar4 >> uVar9;
        iVar6 = *(uint *)((int)local_48 + iVar6) << (uVar18 & 0x3f);
        bVar1 = true;
        if (uVar12 < 0x21) {
          if (uVar12 == 0x20) goto LAB_0007f044;
LAB_0007f014:
          if ((iVar6 != 0 || uVar4 != 0) || uVar12 != 0x20) goto LAB_0007f058;
LAB_0007f020:
          if (uVar2 == 0) {
LAB_0007f068:
            uVar17 = (ushort)(uVar7 >> 6);
            if ((uVar14 == 0 && (iVar6 == 0 && uVar4 == 0)) && (uVar8 == 0 && uVar12 == 0x20)) {
              uVar17 = ((ushort)(uVar7 >> 6) & 1) + uVar17;
            }
            goto LAB_0007f084;
          }
        }
        else {
          bVar1 = false;
          if (uVar12 != 0x20) goto LAB_0007f014;
LAB_0007f044:
          bVar1 = iVar6 == 0 && uVar4 == 0;
          if ((iVar6 == 0 && uVar4 == 0) && uVar12 == 0x20) goto LAB_0007f020;
LAB_0007f058:
          if (bVar1) goto LAB_0007f068;
        }
        uVar17 = (short)(uVar7 >> 6) + 1;
        goto LAB_0007f084;
      }
    }
    uVar17 = (ushort)((uint)a >> 6) & 0x1ff | 0x7e00;
    goto LAB_0007f084;
  }
                    /* Unresolved local var: u128 roundBits@[???] */
  uVar2 = (uint)a & 0x3f;
  bVar1 = in__r4 != 0;
  if (uVar2 != 0x20) {
    bVar1 = 0x20 < uVar2;
  }
  if (in__r5 == 0) {
    iVar6 = in__r6;
    if (in__r4 != 0 || uVar2 != 0x20) goto LAB_0007ee44;
LAB_0007edbc:
    sVar16 = (short)((uint)a >> 6);
    if (iVar6 == 0) goto LAB_0007ee54;
  }
  else {
    iVar6 = in__r5;
    if (in__r4 == 0 && uVar2 == 0x20) goto LAB_0007edbc;
LAB_0007ee44:
    sVar16 = (short)((uint)a >> 6);
    if (!bVar1) {
LAB_0007ee54:
      uVar17 = (short)((uint)a >> 6) + 0x4000;
      if ((in__r6 == 0 && in__r4 == 0) && (in__r5 == 0 && uVar2 == 0x20)) {
        uVar17 = uVar17 + ((ushort)((uint)a >> 6) & 1);
      }
      goto LAB_0007f084;
    }
  }
  uVar17 = sVar16 + 0x4001;
LAB_0007f084:
  return uVar17 | (ushort)((uint)a >> 0x10) & 0x8000;
}

