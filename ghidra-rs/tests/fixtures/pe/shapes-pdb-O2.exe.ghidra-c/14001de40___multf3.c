
float16 * __cdecl __multf3(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  longlong lVar1;
  byte bVar2;
  int iVar3;
  ulonglong uVar4;
  float16 *pfVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  float16 *pfVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  longlong lVar18;
  ulonglong uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  uint uVar25;
  ulonglong uVar26;
  uint uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  ulonglong local_50;
  
  local_50 = *(ulonglong *)__return_storage_ptr__;
  uVar30 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar4 = *(ulonglong *)param_1;
  uVar17 = *(ulonglong *)((longlong)param_1 + 8);
  uVar25 = (ushort)(uVar30 >> 0x30) & 0x7fff;
  uVar27 = (ushort)(uVar17 >> 0x30) & 0x7fff;
  pfVar10 = (float16 *)((uVar17 ^ uVar30) & 0x8000000000000000);
  uVar29 = uVar30 & 0xffffffffffff;
  uVar23 = uVar17 & 0xffffffffffff;
  uVar28 = uVar29 >> 0x20;
  if ((uVar25 - 0x7fff < 0xffff8002) || (uVar27 - 0x7fff < 0xffff8002)) {
    uVar30 = uVar30 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar30 && (ulonglong)(local_50 == 0) <= uVar30 + 0x8001000000000000) {
      return (float16 *)0x800000000000;
    }
    uVar6 = uVar17 & 0x7fffffffffffffff;
    if (0x7ffeffffffffffff < uVar6 && (ulonglong)(uVar4 == 0) <= uVar6 + 0x8001000000000000) {
      return (float16 *)(uVar17 | 0x800000000000);
    }
    if (uVar30 == 0x7fff000000000000 && local_50 == 0) {
      return (float16 *)0x0;
    }
    pfVar5 = (float16 *)(uVar6 ^ 0x7fff000000000000 | uVar4);
    if (pfVar5 == (float16 *)0x0) {
      return (float16 *)0x0;
    }
    if (local_50 == 0 && uVar30 == 0) {
      return pfVar5;
    }
    if (uVar4 == 0 && uVar6 == 0) {
      return pfVar5;
    }
    iVar3 = 0;
    if (uVar30 >> 0x30 == 0) {
      lVar18 = 0x3f;
      if (uVar29 != 0) {
        for (; uVar29 >> lVar18 == 0; lVar18 = lVar18 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (local_50 != 0) {
        for (; local_50 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
      if (uVar29 != 0) {
        bVar2 = (byte)lVar18 ^ 0x3f;
      }
      bVar2 = bVar2 - 0xf;
      uVar30 = local_50 >> 0x40 - (bVar2 & 0x3f);
      uVar17 = local_50 << (bVar2 & 0x3f);
      local_50 = uVar17;
      uVar29 = uVar29 << (bVar2 & 0x3f) | uVar30;
      if ((bVar2 & 0x40) != 0) {
        local_50 = 0;
        uVar29 = uVar17;
      }
      iVar3 = 1 - (uint)bVar2;
      uVar28 = uVar29 >> 0x20;
    }
    if (uVar6 >> 0x30 == 0) {
      lVar18 = 0x3f;
      if (uVar23 != 0) {
        for (; uVar23 >> lVar18 == 0; lVar18 = lVar18 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (uVar4 != 0) {
        for (; uVar4 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
      if (uVar23 != 0) {
        bVar2 = (byte)lVar18 ^ 0x3f;
      }
      bVar2 = bVar2 - 0xf;
      uVar30 = uVar4 >> 0x40 - (bVar2 & 0x3f);
      uVar17 = uVar4 << (bVar2 & 0x3f);
      uVar4 = uVar17;
      uVar23 = uVar23 << (bVar2 & 0x3f) | uVar30;
      if ((bVar2 & 0x40) != 0) {
        uVar4 = 0;
        uVar23 = uVar17;
      }
      iVar3 = (iVar3 - (uint)bVar2) + 1;
    }
  }
  else {
    iVar3 = 0;
  }
  uVar28 = uVar28 | 0x10000;
  uVar24 = (ulonglong)((uint)(uVar23 >> 0x11) | 0x80000000);
  uVar26 = (ulonglong)((uint)(uVar23 << 0xf) | (uint)(uVar4 >> 0x31));
  uVar11 = (uVar4 & 0x1ffffffffffff) >> 0x11;
  lVar18 = (uVar4 & 0x1ffff) * 0x8000;
  uVar29 = uVar29 & 0xffffffff;
  uVar8 = local_50 >> 0x20;
  local_50 = local_50 & 0xffffffff;
  uVar12 = uVar11 * local_50 + uVar8 * lVar18;
  uVar30 = uVar11 * uVar8 + uVar29 * lVar18;
  uVar9 = (ulonglong)CARRY8(uVar11 * uVar8,uVar29 * lVar18);
  uVar23 = uVar29 * uVar11 + uVar28 * lVar18;
  uVar6 = uVar23 + uVar24 * local_50;
  uVar7 = uVar6 + uVar26 * uVar8;
  uVar15 = uVar24 * uVar29 + uVar26 * uVar28;
  uVar4 = (ulonglong)CARRY8(uVar11 * local_50,uVar8 * lVar18) << 0x20 | uVar12 >> 0x20;
  uVar12 = uVar12 << 0x20;
  uVar16 = uVar15 << 0x20;
  uVar19 = uVar24 * uVar8 + uVar28 * uVar11;
  uVar20 = uVar19 + uVar26 * uVar29;
  uVar21 = uVar20 + uVar16;
  uVar31 = uVar30 + uVar26 * local_50;
  uVar30 = (ulonglong)CARRY8(uVar30,uVar26 * local_50);
  uVar17 = uVar21 + uVar9;
  uVar22 = uVar17 + uVar30;
  uVar32 = uVar31 + uVar4;
  uVar31 = (ulonglong)CARRY8(uVar31,uVar4);
  uVar13 = (ulonglong)CARRY8(uVar29 * uVar11,uVar28 * lVar18) +
           (ulonglong)CARRY8(uVar23,uVar24 * local_50) + (ulonglong)CARRY8(uVar6,uVar26 * uVar8) <<
           0x20 | uVar7 >> 0x20;
  uVar7 = uVar7 << 0x20;
  uVar6 = uVar12 + lVar18 * local_50;
  uVar12 = uVar32 + uVar7 + (ulonglong)CARRY8(uVar12,lVar18 * local_50);
  uVar14 = uVar13 + uVar22;
  uVar4 = (ulonglong)CARRY8(uVar7,uVar32);
  uVar23 = uVar14 + uVar31;
  uVar7 = uVar23 + uVar4;
  uVar30 = (ulonglong)CARRY8(uVar24 * uVar8,uVar28 * uVar11) + uVar24 * uVar28 +
           (ulonglong)CARRY8(uVar19,uVar26 * uVar29) +
           ((ulonglong)CARRY8(uVar24 * uVar29,uVar26 * uVar28) << 0x20 | uVar15 >> 0x20) +
           (ulonglong)CARRY8(uVar20,uVar16) +
           (ulonglong)(CARRY8(uVar21,uVar9) || CARRY8(uVar17,uVar30)) +
           (ulonglong)CARRY8(uVar13,uVar22) +
           (ulonglong)(CARRY8(uVar14,uVar31) || CARRY8(uVar23,uVar4));
  iVar3 = uVar25 + uVar27 + iVar3;
  uVar25 = iVar3 - 0x3fff;
  if ((uVar30 >> 0x30 & 1) == 0) {
    uVar30 = uVar30 * 2 | uVar7 >> 0x3f;
    uVar7 = uVar7 * 2 | uVar12 >> 0x3f;
    uVar12 = uVar12 * 2 | uVar6 >> 0x3f;
    uVar6 = uVar6 * 2;
  }
  else {
    uVar25 = iVar3 - 0x3ffe;
  }
  if ((int)uVar25 < 0x7fff) {
    if ((int)uVar25 < 1) {
      uVar27 = 1 - uVar25;
      if (0x7f < uVar27) {
        return pfVar10;
      }
      bVar2 = (char)uVar25 - 1;
      uVar17 = uVar6 << (bVar2 & 0x3f);
      uVar4 = uVar17;
      if ((bVar2 & 0x40) != 0) {
        uVar4 = 0;
      }
      uVar29 = uVar12 << (bVar2 & 0x3f) | uVar6 >> 0x40 - (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar29 = uVar17;
      }
      uVar23 = uVar7 << (bVar2 & 0x3f);
      uVar17 = uVar23;
      if ((bVar2 & 0x40) != 0) {
        uVar17 = 0;
      }
      uVar28 = uVar30 << (bVar2 & 0x3f) | uVar7 >> 0x40 - (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar28 = uVar23;
      }
      bVar2 = (byte)uVar27;
      uVar8 = uVar30 >> (bVar2 & 0x3f);
      uVar23 = uVar8;
      if ((uVar27 & 0x40) != 0) {
        uVar23 = 0;
      }
      uVar7 = uVar7 >> (bVar2 & 0x3f) | uVar30 << 0x40 - (bVar2 & 0x3f);
      if ((uVar27 & 0x40) != 0) {
        uVar7 = uVar8;
      }
      uVar8 = uVar12 >> (bVar2 & 0x3f);
      uVar30 = 0;
      if ((uVar27 & 0x40) == 0) {
        uVar30 = uVar8;
      }
      uVar6 = uVar6 >> (bVar2 & 0x3f) | uVar12 << 0x40 - (bVar2 & 0x3f);
      if ((uVar27 & 0x40) != 0) {
        uVar6 = uVar8;
      }
      uVar12 = uVar30 | uVar28;
      uVar6 = (uVar29 != 0 || uVar4 != 0) | uVar6 | uVar17;
    }
    else {
      uVar23 = (ulonglong)uVar25 << 0x30 | uVar30 & 0xffffffffffff;
    }
    uVar30 = (ulonglong)
             (0x8000000000000000 < uVar12 || 0x8000000000000000 - uVar12 < (ulonglong)(uVar6 != 0));
    uVar4 = uVar7 + uVar30;
    pfVar10 = (float16 *)
              (uVar23 + CARRY8(uVar7,uVar30) +
               (ulonglong)
               CARRY8((ulonglong)((uint)(uVar12 == 0x8000000000000000 && uVar6 == 0) & (uint)uVar4),
                      uVar4) | (ulonglong)pfVar10);
  }
  else {
    pfVar10 = (float16 *)0x7fff000000000000;
  }
  return pfVar10;
}

