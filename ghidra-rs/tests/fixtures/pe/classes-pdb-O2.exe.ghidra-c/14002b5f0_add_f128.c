
float16 * __cdecl add_f128(float16 *__return_storage_ptr__,float16 *param_1,float16 *param_2)

{
  longlong lVar1;
  byte bVar3;
  byte bVar2;
  ulonglong uVar4;
  float16 *pfVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  float16 *pfVar9;
  ulonglong uVar10;
  longlong lVar11;
  uint uVar12;
  ulonglong uVar13;
  float16 *pfVar14;
  float16 *pfVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  uint uVar18;
  
  uVar7 = *(ulonglong *)param_1;
  pfVar9 = *(float16 **)((longlong)param_1 + 8);
  uVar6 = *(ulonglong *)__return_storage_ptr__;
  pfVar14 = *(float16 **)((longlong)__return_storage_ptr__ + 8);
  uVar10 = (ulonglong)pfVar14 & 0x7fffffffffffffff;
  uVar4 = (ulonglong)pfVar9 & 0x7fffffffffffffff;
  if ((uVar10 + 0x8001000000000000 < 0x8001000000000000 || uVar10 < (uVar6 == 0)) ||
     (uVar4 + 0x8001000000000000 < 0x8001000000000000 || uVar4 < (uVar7 == 0))) {
    if (0x7ffeffffffffffff < uVar10 && (ulonglong)(uVar6 == 0) <= uVar10 + 0x8001000000000000) {
      return (float16 *)((ulonglong)pfVar14 | 0x800000000000);
    }
    if (0x7ffeffffffffffff < uVar4 && (ulonglong)(uVar7 == 0) <= uVar4 + 0x8001000000000000) {
      return (float16 *)0x800000000000;
    }
    if (uVar10 == 0x7fff000000000000 && uVar6 == 0) {
      return (float16 *)
             ((ulonglong)pfVar9 ^ (ulonglong)pfVar14 ^ 0x8000000000000000 | uVar7 ^ uVar6);
    }
    if (uVar4 == 0x7fff000000000000 && uVar7 == 0) {
      return pfVar14;
    }
    if (uVar6 == 0 && uVar10 == 0) {
      return pfVar14;
    }
    if (uVar7 == 0 && uVar4 == 0) {
      return pfVar14;
    }
  }
  pfVar5 = pfVar14;
  uVar13 = uVar6;
  pfVar15 = pfVar9;
  if (uVar10 < uVar4 || uVar10 - uVar4 < (ulonglong)(uVar6 < uVar7)) {
    pfVar5 = pfVar9;
    uVar13 = uVar7;
    pfVar15 = pfVar14;
    uVar7 = uVar6;
  }
  uVar18 = (ushort)((ulonglong)pfVar15 >> 0x30) & 0x7fff;
  uVar6 = (ulonglong)pfVar5 & 0xffffffffffff;
  uVar12 = (ushort)((ulonglong)pfVar5 >> 0x30) & 0x7fff;
  if (((ulonglong)pfVar5 & 0x7fff000000000000) == 0) {
    lVar11 = 0x3f;
    if (uVar6 != 0) {
      for (; uVar6 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar13 != 0) {
      for (; uVar13 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
    if (uVar6 != 0) {
      bVar2 = (byte)lVar11 ^ 0x3f;
    }
    bVar2 = bVar2 - 0xf;
    uVar4 = uVar13 >> 0x40 - (bVar2 & 0x3f);
    uVar10 = uVar13 << (bVar2 & 0x3f);
    uVar13 = uVar10;
    uVar6 = uVar6 << (bVar2 & 0x3f) | uVar4;
    if ((bVar2 & 0x40) != 0) {
      uVar13 = 0;
      uVar6 = uVar10;
    }
    uVar12 = 1 - bVar2;
  }
  uVar4 = (ulonglong)pfVar15 & 0xffffffffffff;
  if (((ulonglong)pfVar15 & 0x7fff000000000000) == 0) {
    uVar4 = (ulonglong)pfVar15 & 0xffffffffffff;
    lVar11 = 0x3f;
    if (uVar4 != 0) {
      for (; uVar4 >> lVar11 == 0; lVar11 = lVar11 + -1) {
      }
    }
    lVar1 = 0x3f;
    if (uVar7 != 0) {
      for (; uVar7 >> lVar1 == 0; lVar1 = lVar1 + -1) {
      }
    }
    bVar2 = ((byte)lVar1 ^ 0x3f) + 0x40;
    if (uVar4 != 0) {
      bVar2 = (byte)lVar11 ^ 0x3f;
    }
    bVar2 = bVar2 - 0xf;
    uVar10 = uVar7 >> 0x40 - (bVar2 & 0x3f);
    uVar17 = uVar7 << (bVar2 & 0x3f);
    uVar7 = uVar17;
    uVar4 = uVar4 << (bVar2 & 0x3f) | uVar10;
    if ((bVar2 & 0x40) != 0) {
      uVar7 = 0;
      uVar4 = uVar17;
    }
    uVar18 = 1 - bVar2;
  }
  uVar10 = uVar7 << 3;
  uVar7 = uVar4 << 3 | uVar7 >> 0x3d | 0x8000000000000;
  uVar18 = uVar12 - uVar18;
  if (uVar18 != 0) {
    if (uVar18 < 0x80) {
      bVar3 = (byte)uVar18;
      bVar2 = -bVar3;
      uVar16 = uVar10 << (bVar2 & 0x3f);
      uVar17 = uVar16;
      uVar4 = uVar7 << (bVar2 & 0x3f) | uVar10 >> 0x40 - (bVar2 & 0x3f);
      if ((bVar2 & 0x40) != 0) {
        uVar17 = 0;
        uVar4 = uVar16;
      }
      uVar16 = uVar7 << 0x40 - (bVar3 & 0x3f);
      uVar8 = uVar7 >> (bVar3 & 0x3f);
      uVar7 = uVar8;
      uVar10 = uVar10 >> (bVar3 & 0x3f) | uVar16;
      if ((uVar18 & 0x40) != 0) {
        uVar7 = 0;
        uVar10 = uVar8;
      }
      uVar10 = uVar10 | (uVar17 != 0 || uVar4 != 0);
    }
    else {
      uVar10 = 1;
      uVar7 = 0;
    }
  }
  uVar4 = uVar13 * 8;
  uVar6 = uVar6 << 3 | uVar13 >> 0x3d | 0x8000000000000;
  if ((longlong)((ulonglong)pfVar9 ^ (ulonglong)pfVar14) < 0) {
    pfVar14 = (float16 *)(uVar4 - uVar10);
    pfVar9 = (float16 *)((uVar6 - uVar7) - (ulonglong)(uVar4 < uVar10));
    if (uVar6 == uVar7 && uVar4 == uVar10) {
      return pfVar14;
    }
    if ((ulonglong)pfVar9 >> 0x33 == 0) {
      lVar11 = 0x3f;
      if (pfVar9 != (float16 *)0x0) {
        for (; (ulonglong)pfVar9 >> lVar11 == 0; lVar11 = lVar11 + -1) {
        }
      }
      lVar1 = 0x3f;
      if (pfVar14 != (float16 *)0x0) {
        for (; (ulonglong)pfVar14 >> lVar1 == 0; lVar1 = lVar1 + -1) {
        }
      }
      uVar18 = (uint)lVar1 ^ 0x3f | 0x40;
      if (pfVar9 != (float16 *)0x0) {
        uVar18 = (uint)lVar11 ^ 0x3f;
      }
      uVar18 = uVar18 - 0xc;
      bVar2 = (byte)uVar18 & 0x3f;
      uVar7 = (ulonglong)pfVar14 >> 0x40 - bVar2;
      pfVar15 = (float16 *)((longlong)pfVar14 << ((byte)uVar18 & 0x3f));
      pfVar14 = pfVar15;
      pfVar9 = (float16 *)((longlong)pfVar9 << bVar2 | uVar7);
      if ((uVar18 & 0x40) != 0) {
        pfVar14 = (float16 *)0x0;
        pfVar9 = pfVar15;
      }
      uVar12 = uVar12 - uVar18;
      goto LAB_14002b913;
    }
  }
  else {
    pfVar14 = (float16 *)(uVar4 + uVar10);
    pfVar9 = (float16 *)(uVar7 + uVar6 + (ulonglong)CARRY8(uVar4,uVar10));
    if (((ulonglong)pfVar9 >> 0x34 & 1) != 0) {
      pfVar14 = (float16 *)
                ((ulonglong)pfVar14 >> 1 | (longlong)pfVar9 << 0x3f | (ulonglong)((uint)uVar10 & 1))
      ;
      pfVar9 = (float16 *)((ulonglong)pfVar9 >> 1);
      uVar12 = uVar12 + 1;
    }
  }
  if (0x7ffe < (int)uVar12) {
    return (float16 *)0x7fff000000000000;
  }
LAB_14002b913:
  if ((int)uVar12 < 1) {
    bVar2 = 4 - (char)uVar12;
    pfVar15 = (float16 *)((ulonglong)pfVar9 >> (bVar2 & 0x3f));
    if ((bVar2 & 0x40) == 0) {
      pfVar15 = (float16 *)
                ((ulonglong)pfVar14 >> (bVar2 & 0x3f) | (longlong)pfVar9 << 0x40 - (bVar2 & 0x3f));
    }
  }
  else {
    uVar12 = (uint)pfVar14 & 7;
    lVar11 = (ulonglong)(4 < uVar12) + ((ulonglong)pfVar14 >> 3 | (longlong)pfVar9 << 0x3d);
    pfVar15 = (float16 *)((ulonglong)((uint)(uVar12 == 4) & (uint)lVar11) + lVar11);
  }
  return pfVar15;
}

