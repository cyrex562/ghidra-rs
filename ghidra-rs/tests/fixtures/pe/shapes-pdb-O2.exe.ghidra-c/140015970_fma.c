
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double __cdecl fma(double param_1,double param_2,double param_3)

{
  ulonglong uVar1;
  longlong lVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  ulonglong uVar7;
  int iVar8;
  int iVar9;
  double dVar10;
  double dVar11;
  double dVar12;
  double dVar13;
  double dVar14;
  
  uVar3 = (uint)((ulonglong)param_1 >> 0x20);
  if (((uVar3 >> 0x14 & 0x7ff) < 0x7ff) && ((ulonglong)ABS(param_2) < 0x7ff0000000000000)) {
    if (0x7fefffffffffffff < (ulonglong)ABS(param_3)) {
      return param_3;
    }
    if (((param_1 != 0.0) || (NAN(param_1))) && ((param_2 != 0.0 || (NAN(param_2))))) {
      if ((param_3 == 0.0) && (!NAN(param_3))) {
        return param_1 * param_2;
      }
      iVar8 = 0;
      if ((~(uVar3 >> 0x14) & 0x7ff) == 0) {
LAB_140015a93:
        iVar9 = 0;
      }
      else if ((uVar3 >> 0x14 & 0x7ff) == 0) {
        uVar7 = (longlong)param_1 << 0xc;
        if (uVar7 == 0) goto LAB_140015a93;
        uVar1 = 0x3f;
        if (uVar7 != 0) {
          for (; uVar7 >> uVar1 == 0; uVar1 = uVar1 - 1) {
          }
        }
        bVar4 = (byte)(uVar1 ^ 0x3f);
        uVar7 = 0;
        if (bVar4 < 0x33) {
          uVar7 = (longlong)param_1 << (bVar4 + 1 & 0x3f) & 0xfffffffffffff;
        }
        param_1 = (double)(uVar7 | (ulonglong)param_1 & 0x8000000000000000 | 0x3fe0000000000000);
        iVar9 = -0x3fe - (int)(uVar1 ^ 0x3f);
      }
      else {
        param_1 = (double)((ulonglong)param_1 & 0x800fffffffffffff | 0x3fe0000000000000);
        iVar9 = (uVar3 >> 0x14 & 0x7ff) - 0x3fe;
      }
      uVar3 = (uint)((ulonglong)param_2 >> 0x20);
      uVar5 = uVar3 >> 0x14;
      if ((~uVar5 & 0x7ff) != 0) {
        if ((uVar5 & 0x7ff) == 0) {
          uVar7 = (longlong)param_2 << 0xc;
          if (uVar7 != 0) {
            uVar1 = 0x3f;
            if (uVar7 != 0) {
              for (; uVar7 >> uVar1 == 0; uVar1 = uVar1 - 1) {
              }
            }
            bVar4 = (byte)(uVar1 ^ 0x3f);
            uVar7 = 0;
            if (bVar4 < 0x33) {
              uVar7 = (longlong)param_2 << (bVar4 + 1 & 0x3f) & 0xfffffffffffff;
            }
            param_2 = (double)(uVar7 | (ulonglong)param_2 & 0x8000000000000000 | 0x3fe0000000000000)
            ;
            iVar8 = -0x3fe - (int)(uVar1 ^ 0x3f);
          }
        }
        else {
          param_2 = (double)((ulonglong)param_2 & 0x800fffffffffffff | 0x3fe0000000000000);
          iVar8 = (uVar3 >> 0x14 & 0x7ff) - 0x3fe;
        }
      }
      iVar6 = 0;
      uVar3 = (uint)((ulonglong)param_3 >> 0x20);
      uVar5 = uVar3 >> 0x14;
      if ((~uVar5 & 0x7ff) != 0) {
        if ((uVar5 & 0x7ff) == 0) {
          uVar7 = (longlong)param_3 << 0xc;
          if (uVar7 != 0) {
            uVar1 = 0x3f;
            if (uVar7 != 0) {
              for (; uVar7 >> uVar1 == 0; uVar1 = uVar1 - 1) {
              }
            }
            bVar4 = (byte)(uVar1 ^ 0x3f);
            uVar7 = 0;
            if (bVar4 < 0x33) {
              uVar7 = (longlong)param_3 << (bVar4 + 1 & 0x3f) & 0xfffffffffffff;
            }
            param_3 = (double)(uVar7 | (ulonglong)param_3 & 0x8000000000000000 | 0x3fe0000000000000)
            ;
            iVar6 = -0x3fe - (int)(uVar1 ^ 0x3f);
          }
        }
        else {
          param_3 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
          iVar6 = (uVar3 >> 0x14 & 0x7ff) - 0x3fe;
        }
      }
      iVar8 = iVar8 + iVar9;
      if (iVar8 - iVar6 < 0x6b) {
        dVar10 = ldexp__func_38(param_3,-(iVar8 - iVar6));
      }
      else {
        dVar10 = (double)((ulonglong)param_3 & (ulonglong)DAT_14002c0e0 | (ulonglong)DAT_14002c0f0);
      }
      dVar11 = (param_1 - param_1 * 134217729.0) + param_1 * 134217729.0;
      dVar12 = (param_2 - param_2 * 134217729.0) + param_2 * 134217729.0;
      dVar14 = dVar12 * (param_1 - dVar11) + dVar11 * (param_2 - dVar12);
      dVar13 = dVar11 * dVar12 + dVar14;
      dVar11 = (param_2 - dVar12) * (param_1 - dVar11) + (dVar11 * dVar12 - dVar13) + dVar14;
      param_3 = dVar13 + dVar10;
      if ((param_3 != 0.0) || (NAN(param_3))) {
        dVar12 = (dVar13 - (param_3 - (param_3 - dVar13))) + (dVar10 - (param_3 - dVar13));
        dVar10 = dVar11 + dVar12;
        dVar11 = (dVar11 - (dVar10 - dVar12)) + (dVar12 - (dVar10 - (dVar10 - dVar12)));
        if (((dVar11 != 0.0) || (NAN(dVar11))) && (((ulonglong)dVar10 & 1) == 0)) {
          dVar10 = (double)(((longlong)dVar10 - (((ulonglong)dVar11 ^ (ulonglong)dVar10) >> 0x3e)) +
                           1);
        }
        dVar11 = ABS(param_3);
        if ((ulonglong)dVar11 >> 0x34 == 0x7ff) {
          iVar9 = (0x7ff0000000000000 < (ulonglong)dVar11) + 0x7fffffff;
        }
        else {
          uVar3 = (uint)((ulonglong)dVar11 >> 0x20);
          if (uVar3 >> 0x14 == 0) {
            if (dVar11 == 0.0) {
              iVar9 = -0x80000000;
            }
            else {
              lVar2 = 0x3f;
              if (dVar11 != 0.0) {
                for (; (ulonglong)dVar11 >> lVar2 == 0; lVar2 = lVar2 + -1) {
                }
              }
              iVar9 = (int)lVar2 + -0x432;
            }
          }
          else {
            iVar9 = (uVar3 >> 0x14) - 0x3ff;
          }
        }
        if (iVar9 + iVar8 < -0x3fe) {
          dVar10 = add_and_denorm(param_3,dVar10,iVar8);
          return dVar10;
        }
        dVar10 = ldexp__func_38(param_3 + dVar10,iVar8);
        return dVar10;
      }
      dVar10 = ldexp__func_38(dVar11,iVar8);
      goto LAB_140015a07;
    }
  }
  dVar10 = param_1 * param_2;
LAB_140015a07:
                    /* WARNING: Read-only address (ram,0x00014002c0e0) is written */
                    /* WARNING: Read-only address (ram,0x00014002c0f0) is written */
  return param_3 + dVar10;
}

