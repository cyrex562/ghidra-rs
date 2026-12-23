
double __cdecl __muldf3(double param_1,double param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  byte bVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint local_68;
  int local_64;
  uint local_5c;
  uint local_58;
  uint local_30;
  uint uStack_2c;
  uint local_28;
  uint uStack_24;
  
  uStack_24 = (uint)((ulonglong)param_1 >> 0x20);
  local_28 = SUB84(param_1,0);
  uStack_2c = (uint)((ulonglong)param_2 >> 0x20);
  uVar15 = uStack_24 >> 0x14 & 0x7ff;
  uVar3 = (uStack_2c ^ uStack_24) & 0x80000000;
  uVar9 = uStack_2c >> 0x14 & 0x7ff;
  local_5c = uStack_24 & 0xfffff;
  local_58 = uStack_2c & 0xfffff;
  local_30 = SUB84(param_2,0);
  local_68 = local_30;
  if ((uVar15 - 0x7ff < 0xfffff802) || (local_64 = 0, uVar9 - 0x7ff < 0xfffff802)) {
    uVar5 = uStack_24 & 0x7fffffff;
    if (0x7ff00000 < uVar5 || 0x7ff00000 - uVar5 < (uint)(local_28 != 0)) {
      uVar3 = uStack_24 | 0x80000;
      local_30 = local_28;
      goto LAB_00428937;
    }
    uVar6 = uStack_2c & 0x7fffffff;
    if (0x7ff00000 < uVar6 || 0x7ff00000 - uVar6 < (uint)(local_30 != 0)) {
      uVar3 = uStack_2c | 0x80000;
      goto LAB_00428937;
    }
    if (uVar5 == 0x7ff00000 && local_28 == 0) {
      if (local_30 == 0 && ((ulonglong)param_2 & 0x7fffffff00000000) == 0) {
        return NAN;
      }
    }
    else {
      if (uVar6 != 0x7ff00000 || local_30 != 0) {
        if ((!(local_28 != 0 || ((ulonglong)param_1 & 0x7fffffff00000000) != 0)) ||
           (!(local_30 != 0 || ((ulonglong)param_2 & 0x7fffffff00000000) != 0))) goto LAB_0042872f;
        local_64 = 0;
        if (uVar5 < 0x100000) {
          iVar14 = 0x1f;
          if (local_28 != 0) {
            for (; local_28 >> iVar14 == 0; iVar14 = iVar14 + -1) {
            }
          }
          bVar12 = 0x3f;
          if (local_28 != 0) {
            bVar12 = (byte)iVar14;
          }
          iVar14 = 0x1f;
          if (((ulonglong)param_1 & 0xfffff00000000) != 0) {
            for (; local_5c >> iVar14 == 0; iVar14 = iVar14 + -1) {
            }
          }
          bVar12 = (bVar12 ^ 0x1f) + 0x20;
          if (((ulonglong)param_1 & 0xfffff00000000) != 0) {
            bVar12 = (byte)iVar14 ^ 0x1f;
          }
          bVar12 = bVar12 + 0x75;
          uVar5 = local_28 >> 0x20 - (bVar12 & 0x1f);
          uVar4 = local_28 << (bVar12 & 0x1f);
          local_28 = uVar4;
          local_5c = local_5c << (bVar12 & 0x1f) | uVar5;
          if ((bVar12 & 0x20) != 0) {
            local_28 = 0;
            local_5c = uVar4;
          }
          local_64 = 1 - (bVar12 & 0x7f);
        }
        if (uVar6 < 0x100000) {
          iVar14 = 0x1f;
          if (local_30 != 0) {
            for (; local_30 >> iVar14 == 0; iVar14 = iVar14 + -1) {
            }
          }
          bVar12 = 0x3f;
          if (local_30 != 0) {
            bVar12 = (byte)iVar14;
          }
          iVar14 = 0x1f;
          if (((ulonglong)param_2 & 0xfffff00000000) != 0) {
            for (; local_58 >> iVar14 == 0; iVar14 = iVar14 + -1) {
            }
          }
          bVar12 = (bVar12 ^ 0x1f) + 0x20;
          if (((ulonglong)param_2 & 0xfffff00000000) != 0) {
            bVar12 = (byte)iVar14 ^ 0x1f;
          }
          bVar12 = bVar12 + 0x75;
          uVar5 = local_30 << (bVar12 & 0x1f);
          local_68 = uVar5;
          local_58 = local_58 << (bVar12 & 0x1f) | local_30 >> 0x20 - (bVar12 & 0x1f);
          if ((bVar12 & 0x20) != 0) {
            local_68 = 0;
            local_58 = uVar5;
          }
          local_64 = (local_64 - (bVar12 & 0x7f)) + 1;
        }
        goto LAB_00428680;
      }
      if (local_28 == 0 && ((ulonglong)param_1 & 0x7fffffff00000000) == 0) {
        return NAN;
      }
    }
  }
  else {
LAB_00428680:
    uVar13 = local_58 << 0xb | local_68 >> 0x15 | 0x80000000;
    lVar1 = (ulonglong)(local_68 << 0xb) * (ulonglong)local_28;
    uVar10 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar4 = (uint)lVar1;
    lVar1 = (ulonglong)uVar13 * (ulonglong)local_28;
    uVar11 = (uint)((ulonglong)lVar1 >> 0x20);
    uVar5 = (uint)lVar1;
    uVar2 = (ulonglong)(local_5c | 0x100000) * (ulonglong)(local_68 << 0xb);
    uVar6 = (uint)uVar2;
    uVar16 = uVar5 + uVar10;
    uVar17 = (uint)CARRY4(uVar5,uVar10);
    lVar1 = (ulonglong)uVar13 * (ulonglong)(local_5c | 0x100000) + (uVar2 >> 0x20);
    uVar7 = (uint)lVar1;
    uVar8 = uVar7 + uVar11;
    uVar10 = uVar16 + uVar6;
    uVar5 = (uint)CARRY4(uVar16,uVar6);
    uVar6 = uVar8 + uVar17;
    uVar13 = uVar6 + uVar5;
    uVar5 = (int)((ulonglong)lVar1 >> 0x20) + (uint)CARRY4(uVar7,uVar11) +
            (uint)(CARRY4(uVar8,uVar17) || CARRY4(uVar6,uVar5));
    iVar14 = local_64 + -0x3ff + uVar15 + uVar9;
    if ((uVar5 & 0x100000) == 0) {
      uVar5 = uVar5 * 2 | uVar13 >> 0x1f;
      uVar13 = uVar13 * 2 | uVar10 >> 0x1f;
      uVar10 = uVar10 * 2 | uVar4 >> 0x1f;
      uVar4 = uVar4 * 2;
    }
    else {
      iVar14 = iVar14 + 1;
    }
    if (iVar14 < 0x7ff) {
      if (iVar14 < 1) {
        uVar15 = 1 - iVar14;
        if (0x3f < uVar15) goto LAB_0042872f;
        bVar12 = (char)iVar14 - 1;
        uVar9 = uVar4 << (bVar12 & 0x1f);
        uVar6 = uVar9;
        if ((bVar12 & 0x20) != 0) {
          uVar6 = 0;
        }
        uVar7 = uVar10 << (bVar12 & 0x1f) | uVar4 >> 0x20 - (bVar12 & 0x1f);
        if ((bVar12 & 0x20) != 0) {
          uVar7 = uVar9;
        }
        uVar9 = uVar13 << (bVar12 & 0x1f);
        uVar8 = uVar9;
        if ((bVar12 & 0x20) != 0) {
          uVar8 = 0;
        }
        uVar11 = uVar5 << (bVar12 & 0x1f) | uVar13 >> 0x20 - (bVar12 & 0x1f);
        if ((bVar12 & 0x20) != 0) {
          uVar11 = uVar9;
        }
        bVar12 = (byte)uVar15;
        uVar17 = uVar5 >> (bVar12 & 0x1f);
        uVar9 = uVar17;
        if ((uVar15 & 0x20) != 0) {
          uVar9 = 0;
        }
        uVar13 = uVar13 >> (bVar12 & 0x1f) | uVar5 << 0x20 - (bVar12 & 0x1f);
        if ((uVar15 & 0x20) != 0) {
          uVar13 = uVar17;
        }
        uVar17 = uVar10 >> (bVar12 & 0x1f);
        uVar5 = 0;
        if ((uVar15 & 0x20) == 0) {
          uVar5 = uVar17;
        }
        uVar4 = uVar4 >> (bVar12 & 0x1f) | uVar10 << 0x20 - (bVar12 & 0x1f);
        if ((uVar15 & 0x20) != 0) {
          uVar4 = uVar17;
        }
        uVar10 = uVar5 | uVar11;
        uVar4 = uVar4 | uVar8 | (uint)(uVar7 != 0 || uVar6 != 0);
      }
      else {
        uVar9 = iVar14 << 0x14 | uVar5 & 0xfffff;
      }
      uVar15 = (uint)(0x80000000 < uVar10 || 0x80000000 - uVar10 < (uint)(uVar4 != 0));
      uVar5 = uVar13 + uVar15;
      uVar6 = (uVar10 == 0x80000000 && uVar4 == 0) & uVar5;
      local_30 = uVar6 + uVar5;
      uVar3 = uVar9 + CARRY4(uVar13,uVar15) + (uint)CARRY4(uVar6,uVar5) | uVar3;
LAB_00428937:
      return (double)CONCAT44(uVar3,local_30);
    }
  }
  uVar3 = uVar3 | 0x7ff00000;
LAB_0042872f:
  return (double)((ulonglong)uVar3 << 0x20);
}

