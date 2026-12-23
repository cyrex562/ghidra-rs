
double __cdecl __divdf3(double param_1,double param_2)

{
  longlong lVar1;
  longlong lVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  int local_64;
  uint local_60;
  uint local_58;
  uint local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  local_28 = SUB84(param_1,0);
  local_58 = local_28;
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  uStack_2c = (uint)((ulonglong)param_2 >> 0x20);
  uVar16 = uStack_24 >> 0x14 & 0x7ff;
  uVar7 = uStack_2c & 0xfffff;
  uVar5 = (uStack_2c ^ uStack_24) & 0x80000000;
  uVar10 = uStack_2c >> 0x14 & 0x7ff;
  local_60 = uStack_24 & 0xfffff;
  local_30 = SUB84(param_2,0);
  if ((uVar16 - 0x7ff < 0xfffff802) || (local_64 = 0, uVar10 - 0x7ff < 0xfffff802)) {
    uStack_24 = uStack_24 & 0x7fffffff;
    if (0x7ff00000 < uStack_24 || 0x7ff00000 - uStack_24 < (uint)(local_28 != 0)) {
      return (double)((ulonglong)param_1 | 0x8000000000000);
    }
    uVar6 = uStack_2c & 0x7fffffff;
    if (0x7ff00000 < uVar6 || 0x7ff00000 - uVar6 < (uint)(local_30 != 0)) {
      uVar5 = uStack_2c | 0x80000;
      goto LAB_00426fe6;
    }
    if (uStack_24 == 0x7ff00000 && local_28 == 0) {
      if (local_30 == 0 && uVar6 == 0x7ff00000) {
        return NAN;
      }
    }
    else {
      if (!(uVar6 != 0x7ff00000 || local_30 != 0)) goto LAB_00426f49;
      if (!(local_28 != 0 || ((ulonglong)param_1 & 0x7fffffff00000000) != 0)) {
        if (local_30 == 0 && ((ulonglong)param_2 & 0x7fffffff00000000) == 0) {
          return NAN;
        }
        goto LAB_00426f49;
      }
      if (local_30 != 0 || ((ulonglong)param_2 & 0x7fffffff00000000) != 0) {
        if (uStack_24 < 0x100000) {
          iVar11 = 0x1f;
          if (local_28 != 0) {
            for (; local_28 >> iVar11 == 0; iVar11 = iVar11 + -1) {
            }
          }
          bVar4 = 0x3f;
          if (local_28 != 0) {
            bVar4 = (byte)iVar11;
          }
          iVar11 = 0x1f;
          if (((ulonglong)param_1 & 0xfffff00000000) != 0) {
            for (; local_60 >> iVar11 == 0; iVar11 = iVar11 + -1) {
            }
          }
          bVar4 = (bVar4 ^ 0x1f) + 0x20;
          if (((ulonglong)param_1 & 0xfffff00000000) != 0) {
            bVar4 = (byte)iVar11 ^ 0x1f;
          }
          bVar4 = bVar4 + 0x75;
          uVar3 = local_28 << (bVar4 & 0x1f);
          local_58 = uVar3;
          local_60 = local_60 << (bVar4 & 0x1f) | local_28 >> 0x20 - (bVar4 & 0x1f);
          if ((bVar4 & 0x20) != 0) {
            local_58 = 0;
            local_60 = uVar3;
          }
          local_64 = 1 - (bVar4 & 0x7f);
        }
        else {
          local_64 = 0;
        }
        if (uVar6 < 0x100000) {
          iVar11 = 0x1f;
          if (local_30 != 0) {
            for (; local_30 >> iVar11 == 0; iVar11 = iVar11 + -1) {
            }
          }
          bVar4 = 0x3f;
          if (local_30 != 0) {
            bVar4 = (byte)iVar11;
          }
          iVar11 = 0x1f;
          if (((ulonglong)param_2 & 0xfffff00000000) != 0) {
            for (; uVar7 >> iVar11 == 0; iVar11 = iVar11 + -1) {
            }
          }
          bVar4 = (bVar4 ^ 0x1f) + 0x20;
          if (((ulonglong)param_2 & 0xfffff00000000) != 0) {
            bVar4 = (byte)iVar11 ^ 0x1f;
          }
          bVar4 = bVar4 + 0x75;
          uVar6 = local_30 >> 0x20 - (bVar4 & 0x1f);
          uVar3 = local_30 << (bVar4 & 0x1f);
          local_30 = uVar3;
          uVar7 = uVar7 << (bVar4 & 0x1f) | uVar6;
          if ((bVar4 & 0x20) != 0) {
            local_30 = 0;
            uVar7 = uVar3;
          }
          local_64 = ((bVar4 & 0x7f) - 1) + local_64;
        }
        goto LAB_00426c8e;
      }
    }
  }
  else {
LAB_00426c8e:
    uVar7 = uVar7 | 0x100000;
    uVar6 = uVar7 << 0xb | local_30 >> 0x15;
    uVar3 = (uVar16 - uVar10) + local_64;
    lVar1 = (ulonglong)(uint)-(int)((ulonglong)uVar6 * (ulonglong)(0x7504f333 - uVar6) >> 0x20) *
            (ulonglong)(0x7504f333 - uVar6);
    uVar10 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
    lVar1 = (ulonglong)uVar10 *
            (ulonglong)(uint)-(int)((ulonglong)uVar10 * (ulonglong)uVar6 >> 0x20);
    uVar10 = (uint)lVar1 >> 0x1f | (int)((ulonglong)lVar1 >> 0x20) << 1;
    lVar1 = (ulonglong)uVar10 *
            (ulonglong)(uint)-(int)((ulonglong)uVar10 * (ulonglong)uVar6 >> 0x20);
    uVar16 = ((int)((ulonglong)lVar1 >> 0x20) << 1 | (uint)lVar1 >> 0x1f) - 1;
    lVar1 = (ulonglong)uVar6 * (ulonglong)uVar16 +
            ((ulonglong)uVar16 * (ulonglong)(local_30 << 0xb) >> 0x20);
    iVar11 = (int)lVar1;
    lVar1 = (ulonglong)(-(uint)(iVar11 != 0) - (int)((ulonglong)lVar1 >> 0x20)) * (ulonglong)uVar16;
    uVar10 = (uint)lVar1;
    uVar16 = (uint)((ulonglong)(uint)-iVar11 * (ulonglong)uVar16 >> 0x20);
    uVar6 = uVar10 + uVar16;
    uVar17 = uVar6 - 2;
    uVar16 = (int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar10,uVar16) + -1 + (uint)(1 < uVar6);
    uVar6 = (uint)((ulonglong)uVar17 * (ulonglong)(local_58 * 4) >> 0x20);
    uVar12 = local_60 << 2 | local_58 >> 0x1e | 0x400000;
    lVar1 = (ulonglong)uVar16 * (ulonglong)(local_58 * 4);
    uVar8 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar10 = (uint)lVar1;
    lVar1 = (ulonglong)uVar17 * (ulonglong)uVar12;
    uVar9 = (uint)((ulonglong)lVar1 >> 0x20);
    lVar2 = (ulonglong)uVar16 * (ulonglong)uVar12;
    uVar12 = (uint)lVar2;
    uVar17 = (uint)CARRY4(uVar10,uVar6);
    uVar13 = uVar12 + uVar9;
    uVar14 = uVar13 + uVar8;
    uVar10 = (uint)CARRY4(uVar10 + uVar6,(uint)lVar1);
    uVar16 = uVar14 + uVar17;
    uVar6 = uVar16 + uVar10;
    uVar10 = (int)((ulonglong)lVar2 >> 0x20) + (uint)CARRY4(uVar12,uVar9) +
             (uint)CARRY4(uVar13,uVar8) + (uint)(CARRY4(uVar14,uVar17) || CARRY4(uVar16,uVar10));
    if ((uVar10 & 0xffe00000) == 0) {
      iVar11 = (int)((ulonglong)uVar6 * (ulonglong)local_30);
      iVar15 = (local_58 * 0x200000 -
               (uVar10 * local_30 +
               uVar6 * uVar7 + (int)((ulonglong)uVar6 * (ulonglong)local_30 >> 0x20))) -
               (uint)(iVar11 != 0);
      uVar3 = uVar3 - 1;
    }
    else {
      uVar6 = uVar6 >> 1 | uVar10 * -0x80000000;
      uVar10 = uVar10 >> 1;
      iVar11 = (int)((ulonglong)uVar6 * (ulonglong)local_30);
      iVar15 = (local_58 * 0x100000 -
               (uVar10 * local_30 +
               (int)((ulonglong)uVar6 * (ulonglong)local_30 >> 0x20) + uVar6 * uVar7)) -
               (uint)(iVar11 != 0);
    }
    if ((int)uVar3 < 0x400) {
      uVar12 = iVar15 << 1 | (uint)-iVar11 >> 0x1f;
      uVar16 = iVar11 * -2;
      if (-0x3ff < (int)uVar3) {
        uVar7 = (uint)(uVar7 <= uVar12 && (uint)(uVar16 < local_30) <= uVar12 - uVar7);
        return (double)CONCAT44((uVar10 & 0xfffff | uVar5) + (uVar3 + 0x3ff) * 0x100000 +
                                (uint)CARRY4(uVar7,uVar6),uVar7 + uVar6);
      }
      if (uVar3 + 0x3ff == 0) {
        uVar7 = (uint)(uVar7 <= uVar12 && (uint)(uVar16 < local_30) <= uVar12 - uVar7);
        if ((uVar10 & 0xfffff) + (uint)CARRY4(uVar6,uVar7) == 0x100000 && uVar6 + uVar7 == 0) {
          return (double)((ulonglong)(uVar5 + 0x100000) << 0x20);
        }
      }
      else {
        if (uVar3 < 0xfffffbcd) goto LAB_00426f49;
        uVar7 = (uint)(uVar7 <= uVar12 && (uint)(uVar16 < local_30) <= uVar12 - uVar7);
      }
      uVar10 = uVar10 + CARRY4(uVar6,uVar7);
      bVar4 = 2 - (char)uVar3;
      uVar16 = 0;
      uVar3 = uVar10 >> (bVar4 & 0x1f);
      if ((bVar4 & 0x20) == 0) {
        local_30 = uVar6 + uVar7 >> (bVar4 & 0x1f) | uVar10 << 0x20 - (bVar4 & 0x1f);
        uVar16 = uVar3;
      }
      else {
        local_30 = uVar3;
      }
      uVar5 = uVar16 & 0xfffff | uVar5;
LAB_00426fe6:
      return (double)CONCAT44(uVar5,local_30);
    }
  }
  uVar5 = uVar5 | 0x7ff00000;
LAB_00426f49:
  return (double)((ulonglong)uVar5 << 0x20);
}

