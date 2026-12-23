
/* WARNING: Removing unreachable block (ram,0x000140035002) */

ulong64 __cdecl __udivmoddi4(ulong64 param_1,ulong64 param_2,ulong64 *param_3)

{
  int iVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  byte bVar4;
  sbyte sVar5;
  byte bVar6;
  uint uVar7;
  uint uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  uint uVar13;
  uint uVar14;
  longlong lVar15;
  ulonglong uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  
  if (param_1 < param_2) {
    if (param_3 != (ulong64 *)0x0) {
      *param_3 = param_1;
    }
    uVar3 = 0;
  }
  else {
    uVar16 = param_1 >> 0x20;
    uVar20 = (uint)(param_1 >> 0x20);
    uVar17 = (uint)param_2;
    uVar18 = (uint)param_1;
    if (param_2 >> 0x20 == 0) {
      if (uVar20 < uVar17) {
        uVar13 = 0x1f;
        if (uVar17 != 0) {
          for (; uVar17 >> uVar13 == 0; uVar13 = uVar13 - 1) {
          }
        }
        bVar4 = (byte)(uVar13 ^ 0x1f);
        if ((uVar13 ^ 0x1f) != 0) {
          param_2 = (ulong64)(uVar17 << (bVar4 & 0x1f));
          param_1 = (ulong64)(uVar18 << (bVar4 & 0x1f));
          uVar16 = (ulonglong)(uVar18 >> (-bVar4 & 0x1f) | uVar20 << (bVar4 & 0x1f));
        }
        uVar17 = (uint)param_2;
        uVar11 = param_2 >> 0x10 & 0xffff;
        uVar2 = uVar16 / uVar11;
        uVar9 = uVar16 % uVar11;
        uVar20 = (uint)(param_1 >> 0x10) & 0xffff;
        uVar18 = (uint)param_1 & 0xffff;
        do {
          uVar13 = (uint)uVar2;
          if ((uVar13 < 0x10000) && (uVar13 * (uVar17 & 0xffff) <= ((int)uVar9 << 0x10 | uVar20)))
          break;
          uVar13 = uVar13 - 1;
          uVar2 = (ulonglong)uVar13;
          uVar14 = (int)uVar9 + (int)uVar11;
          uVar9 = (ulonglong)uVar14;
        } while (uVar14 < 0x10000);
        uVar20 = ((int)uVar16 << 0x10 | uVar20) - uVar13 * uVar17;
        uVar16 = uVar20 / uVar11;
        uVar2 = (ulonglong)uVar20 % uVar11;
        do {
          uVar14 = (uint)uVar16;
          if ((uVar14 < 0x10000) && (uVar14 * (uVar17 & 0xffff) <= ((int)uVar2 << 0x10 | uVar18)))
          break;
          uVar14 = uVar14 - 1;
          uVar16 = (ulonglong)uVar14;
          uVar19 = (int)uVar2 + (int)uVar11;
          uVar2 = (ulonglong)uVar19;
        } while (uVar19 < 0x10000);
        uVar20 = (uVar20 * 0x10000 | uVar18) - uVar17 * uVar14 >> (bVar4 & 0x1f);
        uVar14 = uVar13 * 0x10000 + uVar14;
        uVar16 = 0;
      }
      else {
        uVar2 = param_2 & 0xffffffff;
        uVar9 = uVar16 % uVar2;
        uVar20 = 0x1f;
        if (uVar17 != 0) {
          for (; uVar17 >> uVar20 == 0; uVar20 = uVar20 - 1) {
          }
        }
        bVar4 = (byte)(uVar20 ^ 0x1f);
        if ((uVar20 ^ 0x1f) != 0) {
          param_2 = (ulong64)(uVar17 << (bVar4 & 0x1f));
          param_1 = (ulong64)(uVar18 << (bVar4 & 0x1f));
          uVar9 = (ulonglong)(uVar18 >> (-bVar4 & 0x1f) | (int)uVar9 << (bVar4 & 0x1f));
        }
        uVar17 = (uint)param_2;
        uVar12 = param_2 >> 0x10 & 0xffff;
        uVar11 = uVar9 / uVar12;
        uVar10 = uVar9 % uVar12;
        uVar20 = (uint)(param_1 >> 0x10) & 0xffff;
        uVar18 = (uint)param_1 & 0xffff;
        do {
          uVar13 = (uint)uVar11;
          if ((uVar13 < 0x10000) && (uVar13 * (uVar17 & 0xffff) <= ((int)uVar10 << 0x10 | uVar20)))
          break;
          uVar13 = uVar13 - 1;
          uVar11 = (ulonglong)uVar13;
          uVar14 = (int)uVar10 + (int)uVar12;
          uVar10 = (ulonglong)uVar14;
        } while (uVar14 < 0x10000);
        uVar20 = ((int)uVar9 << 0x10 | uVar20) - uVar13 * uVar17;
        uVar9 = uVar20 / uVar12;
        uVar11 = (ulonglong)uVar20 % uVar12;
        do {
          uVar14 = (uint)uVar9;
          if ((uVar14 < 0x10000) && (uVar14 * (uVar17 & 0xffff) <= ((int)uVar11 << 0x10 | uVar18)))
          break;
          uVar14 = uVar14 - 1;
          uVar9 = (ulonglong)uVar14;
          uVar19 = (int)uVar11 + (int)uVar12;
          uVar11 = (ulonglong)uVar19;
        } while (uVar19 < 0x10000);
        uVar20 = (uVar20 * 0x10000 | uVar18) - uVar17 * uVar14 >> (bVar4 & 0x1f);
        uVar14 = uVar13 * 0x10000 + uVar14;
        uVar16 = uVar16 / uVar2 << 0x20;
      }
      if (param_3 != (ulong64 *)0x0) {
        *param_3 = (ulonglong)uVar20;
      }
      uVar3 = uVar16 | uVar14;
    }
    else {
      uVar13 = 0x1f;
      uVar14 = (uint)(param_2 >> 0x20);
      if (uVar14 != 0) {
        for (; uVar14 >> uVar13 == 0; uVar13 = uVar13 - 1) {
        }
      }
      if ((uVar13 ^ 0x1f) == 0) {
        uVar3 = 1;
        if (param_3 != (ulong64 *)0x0) {
          *param_3 = param_1 - param_2;
        }
      }
      else {
        bVar4 = (byte)(uVar13 ^ 0x1f);
        bVar6 = -bVar4;
        uVar13 = uVar20 >> (bVar6 & 0x1f);
        uVar19 = uVar17 >> (bVar6 & 0x1f) | uVar14 << (bVar4 & 0x1f);
        uVar18 = uVar18 >> (bVar6 & 0x1f) | uVar20 << (bVar4 & 0x1f);
        uVar20 = 0x1f;
        if (uVar19 != 0) {
          for (; uVar19 >> uVar20 == 0; uVar20 = uVar20 - 1) {
          }
        }
        uVar7 = (uVar20 ^ 0x1f) & 0x1f;
        if (uVar7 != 0) {
          sVar5 = (sbyte)uVar7;
          uVar19 = uVar19 << sVar5;
          uVar13 = uVar13 << sVar5 | uVar18 >> (-(char)(uVar20 ^ 0x1f) & 0x1fU);
          uVar18 = uVar18 << sVar5;
        }
        uVar20 = uVar19 >> 0x10;
        uVar16 = (ulonglong)uVar13 / (ulonglong)uVar20;
        uVar2 = (ulonglong)uVar13 % (ulonglong)uVar20;
        do {
          uVar7 = (uint)uVar16;
          if ((uVar7 < 0x10000) &&
             (uVar7 * (uVar19 & 0xffff) <= ((int)uVar2 << 0x10 | uVar18 >> 0x10))) break;
          uVar7 = uVar7 - 1;
          uVar16 = (ulonglong)uVar7;
          uVar8 = (int)uVar2 + uVar20;
          uVar2 = (ulonglong)uVar8;
        } while (uVar8 < 0x10000);
        uVar16 = (ulonglong)((uVar13 << 0x10 | uVar18 >> 0x10) - uVar19 * uVar7);
        uVar2 = uVar16 / uVar20;
        uVar16 = uVar16 % (ulonglong)uVar20;
        do {
          uVar13 = (uint)uVar2;
          if ((uVar13 < 0x10000) &&
             (uVar13 * (uVar19 & 0xffff) <= ((int)uVar16 << 0x10 | uVar18 & 0xffff))) break;
          uVar13 = uVar13 - 1;
          uVar2 = (ulonglong)uVar13;
          uVar8 = (int)uVar16 + uVar20;
          uVar16 = (ulonglong)uVar8;
        } while (uVar8 < 0x10000);
        uVar13 = uVar7 * 0x10000 + uVar13;
        uVar3 = (ulong64)uVar13;
        uVar16 = (param_2 & 0xffffffff) * uVar3;
        lVar15 = (param_2 >> 0x20) * uVar3;
        uVar20 = (uint)(uVar16 >> 0x20);
        uVar19 = (uint)lVar15;
        iVar1 = uVar20 + uVar19;
        uVar18 = (uint)uVar16;
        if (((int)((ulonglong)lVar15 >> 0x20) != -(uint)CARRY4(uVar20,uVar19)) ||
           (param_1 < CONCAT44(iVar1,uVar18))) {
          uVar3 = (ulong64)(uVar13 - 1);
          uVar16 = (ulonglong)(uVar18 - uVar17);
          iVar1 = (-uVar14 - (uint)(uVar18 < uVar17)) + iVar1;
        }
        if (param_3 != (ulong64 *)0x0) {
          *param_3 = param_1 - CONCAT44(iVar1,(int)uVar16);
        }
      }
    }
  }
  return uVar3;
}

