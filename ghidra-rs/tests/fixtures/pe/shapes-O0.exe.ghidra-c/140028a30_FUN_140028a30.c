
/* WARNING: Removing unreachable block (ram,0x000140028bc2) */

ulonglong FUN_140028a30(ulonglong param_1,ulonglong param_2,ulonglong *param_3)

{
  int iVar1;
  byte bVar2;
  sbyte sVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  uint uVar12;
  uint uVar13;
  longlong lVar14;
  ulonglong uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  
  if (param_1 < param_2) {
    if (param_3 != (ulonglong *)0x0) {
      *param_3 = param_1;
    }
    uVar15 = 0;
  }
  else {
    uVar15 = param_1 >> 0x20;
    uVar19 = (uint)(param_1 >> 0x20);
    uVar16 = (uint)param_2;
    uVar17 = (uint)param_1;
    if (param_2 >> 0x20 == 0) {
      if (uVar19 < uVar16) {
        uVar12 = 0x1f;
        if (uVar16 != 0) {
          for (; uVar16 >> uVar12 == 0; uVar12 = uVar12 - 1) {
          }
        }
        bVar2 = (byte)(uVar12 ^ 0x1f);
        if ((uVar12 ^ 0x1f) != 0) {
          param_2 = (ulonglong)(uVar16 << (bVar2 & 0x1f));
          param_1 = (ulonglong)(uVar17 << (bVar2 & 0x1f));
          uVar15 = (ulonglong)(uVar17 >> (-bVar2 & 0x1f) | uVar19 << (bVar2 & 0x1f));
        }
        uVar16 = (uint)param_2;
        uVar9 = param_2 >> 0x10 & 0xffff;
        uVar10 = uVar15 / uVar9;
        uVar7 = uVar15 % uVar9;
        uVar19 = (uint)(param_1 >> 0x10) & 0xffff;
        uVar17 = (uint)param_1 & 0xffff;
        do {
          uVar12 = (uint)uVar10;
          if ((uVar12 < 0x10000) && (uVar12 * (uVar16 & 0xffff) <= ((int)uVar7 << 0x10 | uVar19)))
          break;
          uVar12 = uVar12 - 1;
          uVar10 = (ulonglong)uVar12;
          uVar13 = (int)uVar7 + (int)uVar9;
          uVar7 = (ulonglong)uVar13;
        } while (uVar13 < 0x10000);
        uVar19 = ((int)uVar15 << 0x10 | uVar19) - uVar12 * uVar16;
        uVar15 = uVar19 / uVar9;
        uVar10 = (ulonglong)uVar19 % uVar9;
        do {
          uVar13 = (uint)uVar15;
          if ((uVar13 < 0x10000) && (uVar13 * (uVar16 & 0xffff) <= ((int)uVar10 << 0x10 | uVar17)))
          break;
          uVar13 = uVar13 - 1;
          uVar15 = (ulonglong)uVar13;
          uVar18 = (int)uVar10 + (int)uVar9;
          uVar10 = (ulonglong)uVar18;
        } while (uVar18 < 0x10000);
        uVar19 = (uVar19 * 0x10000 | uVar17) - uVar16 * uVar13 >> (bVar2 & 0x1f);
        uVar13 = uVar12 * 0x10000 + uVar13;
        uVar15 = 0;
      }
      else {
        uVar10 = param_2 & 0xffffffff;
        uVar7 = uVar15 % uVar10;
        uVar19 = 0x1f;
        if (uVar16 != 0) {
          for (; uVar16 >> uVar19 == 0; uVar19 = uVar19 - 1) {
          }
        }
        bVar2 = (byte)(uVar19 ^ 0x1f);
        if ((uVar19 ^ 0x1f) != 0) {
          param_2 = (ulonglong)(uVar16 << (bVar2 & 0x1f));
          param_1 = (ulonglong)(uVar17 << (bVar2 & 0x1f));
          uVar7 = (ulonglong)(uVar17 >> (-bVar2 & 0x1f) | (int)uVar7 << (bVar2 & 0x1f));
        }
        uVar16 = (uint)param_2;
        uVar11 = param_2 >> 0x10 & 0xffff;
        uVar9 = uVar7 / uVar11;
        uVar8 = uVar7 % uVar11;
        uVar19 = (uint)(param_1 >> 0x10) & 0xffff;
        uVar17 = (uint)param_1 & 0xffff;
        do {
          uVar12 = (uint)uVar9;
          if ((uVar12 < 0x10000) && (uVar12 * (uVar16 & 0xffff) <= ((int)uVar8 << 0x10 | uVar19)))
          break;
          uVar12 = uVar12 - 1;
          uVar9 = (ulonglong)uVar12;
          uVar13 = (int)uVar8 + (int)uVar11;
          uVar8 = (ulonglong)uVar13;
        } while (uVar13 < 0x10000);
        uVar19 = ((int)uVar7 << 0x10 | uVar19) - uVar12 * uVar16;
        uVar7 = uVar19 / uVar11;
        uVar9 = (ulonglong)uVar19 % uVar11;
        do {
          uVar13 = (uint)uVar7;
          if ((uVar13 < 0x10000) && (uVar13 * (uVar16 & 0xffff) <= ((int)uVar9 << 0x10 | uVar17)))
          break;
          uVar13 = uVar13 - 1;
          uVar7 = (ulonglong)uVar13;
          uVar18 = (int)uVar9 + (int)uVar11;
          uVar9 = (ulonglong)uVar18;
        } while (uVar18 < 0x10000);
        uVar19 = (uVar19 * 0x10000 | uVar17) - uVar16 * uVar13 >> (bVar2 & 0x1f);
        uVar13 = uVar12 * 0x10000 + uVar13;
        uVar15 = uVar15 / uVar10 << 0x20;
      }
      if (param_3 != (ulonglong *)0x0) {
        *param_3 = (ulonglong)uVar19;
      }
      uVar15 = uVar15 | uVar13;
    }
    else {
      uVar12 = 0x1f;
      uVar13 = (uint)(param_2 >> 0x20);
      if (uVar13 != 0) {
        for (; uVar13 >> uVar12 == 0; uVar12 = uVar12 - 1) {
        }
      }
      if ((uVar12 ^ 0x1f) == 0) {
        uVar15 = 1;
        if (param_3 != (ulonglong *)0x0) {
          *param_3 = param_1 - param_2;
        }
      }
      else {
        bVar2 = (byte)(uVar12 ^ 0x1f);
        bVar4 = -bVar2;
        uVar12 = uVar19 >> (bVar4 & 0x1f);
        uVar18 = uVar16 >> (bVar4 & 0x1f) | uVar13 << (bVar2 & 0x1f);
        uVar17 = uVar17 >> (bVar4 & 0x1f) | uVar19 << (bVar2 & 0x1f);
        uVar19 = 0x1f;
        if (uVar18 != 0) {
          for (; uVar18 >> uVar19 == 0; uVar19 = uVar19 - 1) {
          }
        }
        uVar5 = (uVar19 ^ 0x1f) & 0x1f;
        if (uVar5 != 0) {
          sVar3 = (sbyte)uVar5;
          uVar18 = uVar18 << sVar3;
          uVar12 = uVar12 << sVar3 | uVar17 >> (-(char)(uVar19 ^ 0x1f) & 0x1fU);
          uVar17 = uVar17 << sVar3;
        }
        uVar19 = uVar18 >> 0x10;
        uVar15 = (ulonglong)uVar12 / (ulonglong)uVar19;
        uVar10 = (ulonglong)uVar12 % (ulonglong)uVar19;
        do {
          uVar5 = (uint)uVar15;
          if ((uVar5 < 0x10000) &&
             (uVar5 * (uVar18 & 0xffff) <= ((int)uVar10 << 0x10 | uVar17 >> 0x10))) break;
          uVar5 = uVar5 - 1;
          uVar15 = (ulonglong)uVar5;
          uVar6 = (int)uVar10 + uVar19;
          uVar10 = (ulonglong)uVar6;
        } while (uVar6 < 0x10000);
        uVar15 = (ulonglong)((uVar12 << 0x10 | uVar17 >> 0x10) - uVar18 * uVar5);
        uVar10 = uVar15 / uVar19;
        uVar15 = uVar15 % (ulonglong)uVar19;
        do {
          uVar12 = (uint)uVar10;
          if ((uVar12 < 0x10000) &&
             (uVar12 * (uVar18 & 0xffff) <= ((int)uVar15 << 0x10 | uVar17 & 0xffff))) break;
          uVar12 = uVar12 - 1;
          uVar10 = (ulonglong)uVar12;
          uVar6 = (int)uVar15 + uVar19;
          uVar15 = (ulonglong)uVar6;
        } while (uVar6 < 0x10000);
        uVar12 = uVar5 * 0x10000 + uVar12;
        uVar15 = (ulonglong)uVar12;
        uVar10 = (param_2 & 0xffffffff) * uVar15;
        lVar14 = (param_2 >> 0x20) * uVar15;
        uVar19 = (uint)(uVar10 >> 0x20);
        uVar18 = (uint)lVar14;
        iVar1 = uVar19 + uVar18;
        uVar17 = (uint)uVar10;
        if (((int)((ulonglong)lVar14 >> 0x20) != -(uint)CARRY4(uVar19,uVar18)) ||
           (param_1 < CONCAT44(iVar1,uVar17))) {
          uVar15 = (ulonglong)(uVar12 - 1);
          uVar10 = (ulonglong)(uVar17 - uVar16);
          iVar1 = (-uVar13 - (uint)(uVar17 < uVar16)) + iVar1;
        }
        if (param_3 != (ulonglong *)0x0) {
          *param_3 = param_1 - CONCAT44(iVar1,(int)uVar10);
        }
      }
    }
  }
  return uVar15;
}

