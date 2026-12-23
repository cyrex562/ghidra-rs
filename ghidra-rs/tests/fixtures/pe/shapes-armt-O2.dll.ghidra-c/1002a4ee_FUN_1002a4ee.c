
undefined8
FUN_1002a4ee(uint param_1,uint param_2,uint param_3,uint param_4,uint param_5,uint param_6,
            uint param_7,uint param_8,uint *param_9)

{
  code *pcVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  bool bVar20;
  bool bVar21;
  longlong lVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  
  if (param_8 < param_4 ||
      param_4 - param_8 <
      (uint)(param_7 < param_3 ||
            param_3 - param_7 <
            (uint)(param_6 < param_2 || param_2 - param_6 < (uint)(param_5 <= param_1)))) {
    if (param_7 == 0 && param_8 == 0) {
      if (param_6 < param_4 || param_4 - param_6 < (uint)(param_5 <= param_3)) {
        if (param_5 == 0 && param_6 == 0) goto LAB_1002aba4;
        lVar22 = FUN_1000307c(param_5,param_6,param_3,param_4);
        lVar22 = lVar22 * CONCAT44(param_6,param_5);
        uVar13 = (uint)lVar22;
        uVar7 = param_3 - uVar13;
        uVar13 = (param_4 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(param_3 < uVar13);
        iVar6 = LZCOUNT(param_5) + 0x20;
        if (param_6 != 0) {
          iVar6 = LZCOUNT(param_6);
        }
        if (iVar6 != 0) {
          uVar18 = -iVar6 & 0x3f;
          uVar12 = param_1 >> uVar18 | param_2 << (0x20 - uVar18 & 0xff);
          uVar17 = 0x20 - iVar6;
          uVar8 = uVar18 - 0x20;
          if (-1 < (int)uVar8) {
            uVar12 = param_2 >> (uVar8 & 0xff);
          }
          uVar18 = param_2 >> uVar18;
          param_2 = param_2 << iVar6 | param_1 >> (uVar17 & 0xff);
          if (-1 < (int)uVar8) {
            uVar18 = 0;
          }
          uVar8 = iVar6 - 0x20;
          bVar20 = -1 < (int)uVar8;
          if (bVar20) {
            param_2 = param_1 << (uVar8 & 0xff);
          }
          param_6 = param_5 >> (uVar17 & 0xff) | param_6 << iVar6;
          if (bVar20) {
            param_6 = param_5 << (uVar8 & 0xff);
          }
          param_1 = param_1 << iVar6;
          param_5 = param_5 << iVar6;
          uVar13 = uVar13 << iVar6 | uVar7 >> (uVar17 & 0xff);
          if (bVar20) {
            uVar13 = uVar7 << (uVar8 & 0xff);
          }
          uVar13 = uVar13 | uVar18;
          uVar7 = uVar7 << iVar6;
          if (bVar20) {
            uVar7 = 0;
          }
          uVar7 = uVar7 | uVar12;
          if (bVar20) {
            param_1 = 0;
            param_5 = 0;
          }
        }
        if (param_6 == 0) goto LAB_1002aba4;
        uVar23 = FUN_1000307c(param_6,0,uVar7,uVar13);
        lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_6;
        uVar8 = (uint)lVar22;
        uVar18 = uVar7 - uVar8;
        iVar11 = (uVar13 - ((int)(uVar23 >> 0x20) * param_6 + (int)((ulonglong)lVar22 >> 0x20))) -
                 (uint)(uVar7 < uVar8);
        do {
          iVar9 = (int)(uVar23 >> 0x20);
          if ((iVar9 == 0) &&
             (lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_5,
             uVar13 = (uint)((ulonglong)lVar22 >> 0x20),
             uVar13 < uVar18 || uVar18 - uVar13 < (uint)((uint)lVar22 <= param_2))) break;
          uVar23 = CONCAT44(iVar9 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
          bVar20 = CARRY4(uVar18,param_6);
          uVar18 = uVar18 + param_6;
          iVar9 = iVar11 + (uint)bVar20;
          iVar11 = 0;
        } while (iVar9 == 0);
        iVar11 = (int)uVar23;
        if (param_6 == 0) goto LAB_1002aba4;
        lVar22 = uVar23 * CONCAT44(param_6,param_5);
        uVar13 = (uint)lVar22;
        uVar18 = param_2 - uVar13;
        uVar8 = (uVar7 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(param_2 < uVar13);
        uVar23 = FUN_1000307c(param_6,0,uVar18,uVar8);
        lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_6;
        uVar7 = (uint)lVar22;
        uVar13 = uVar18 - uVar7;
        iVar9 = (uVar8 - ((int)(uVar23 >> 0x20) * param_6 + (int)((ulonglong)lVar22 >> 0x20))) -
                (uint)(uVar18 < uVar7);
        do {
          iVar10 = (int)(uVar23 >> 0x20);
          if ((iVar10 == 0) &&
             (lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_5,
             uVar7 = (uint)((ulonglong)lVar22 >> 0x20),
             uVar7 < uVar13 || uVar13 - uVar7 < (uint)((uint)lVar22 <= param_1))) break;
          uVar23 = CONCAT44(iVar10 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
          bVar20 = CARRY4(uVar13,param_6);
          uVar13 = uVar13 + param_6;
          iVar10 = iVar9 + (uint)bVar20;
          iVar9 = 0;
        } while (iVar10 == 0);
        lVar22 = uVar23 * CONCAT44(param_6,param_5);
        uVar13 = (uint)lVar22;
        uVar7 = (uVar18 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(param_1 < uVar13);
        uVar13 = uVar7 << (0x20U - iVar6 & 0xff) | param_1 - uVar13 >> iVar6;
        bVar20 = (int)(iVar6 - 0x20U) < 0;
        if (!bVar20) {
          uVar13 = uVar7 >> (iVar6 - 0x20U & 0xff);
        }
        uVar7 = uVar7 >> iVar6;
      }
      else {
        iVar6 = LZCOUNT(param_5) + 0x20;
        if (param_6 != 0) {
          iVar6 = LZCOUNT(param_6);
        }
        if (iVar6 != 0) {
          uVar7 = -iVar6 & 0x3f;
          uVar18 = param_1 >> uVar7 | param_2 << (0x20 - uVar7 & 0xff);
          uVar13 = 0x20 - iVar6;
          uVar8 = uVar7 - 0x20;
          if (-1 < (int)uVar8) {
            uVar18 = param_2 >> (uVar8 & 0xff);
          }
          uVar7 = param_2 >> uVar7;
          param_2 = param_2 << iVar6 | param_1 >> (uVar13 & 0xff);
          param_6 = param_5 >> (uVar13 & 0xff) | param_6 << iVar6;
          uVar13 = param_4 << iVar6 | param_3 >> (uVar13 & 0xff);
          if (-1 < (int)uVar8) {
            uVar7 = 0;
          }
          uVar8 = iVar6 - 0x20;
          bVar20 = -1 < (int)uVar8;
          if (bVar20) {
            param_2 = param_1 << (uVar8 & 0xff);
            param_6 = param_5 << (uVar8 & 0xff);
            uVar13 = param_3 << (uVar8 & 0xff);
          }
          param_1 = param_1 << iVar6;
          param_4 = uVar13 | uVar7;
          uVar7 = param_3 << iVar6;
          if (bVar20) {
            uVar7 = 0;
          }
          param_5 = param_5 << iVar6;
          param_3 = uVar18 | uVar7;
          if (bVar20) {
            param_1 = 0;
            param_5 = 0;
          }
        }
        if (param_6 == 0) {
LAB_1002aba4:
                    /* WARNING: Does not return */
          pcVar1 = (code *)software_udf(0xf9,0x1002aba4);
          (*pcVar1)();
        }
        uVar23 = FUN_1000307c(param_6,0,param_3,param_4);
        lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_6;
        uVar7 = (uint)lVar22;
        uVar13 = param_3 - uVar7;
        iVar11 = (param_4 - ((int)(uVar23 >> 0x20) * param_6 + (int)((ulonglong)lVar22 >> 0x20))) -
                 (uint)(param_3 < uVar7);
        do {
          iVar9 = (int)(uVar23 >> 0x20);
          if ((iVar9 == 0) &&
             (lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_5,
             uVar7 = (uint)((ulonglong)lVar22 >> 0x20),
             uVar7 < uVar13 || uVar13 - uVar7 < (uint)((uint)lVar22 <= param_2))) break;
          uVar23 = CONCAT44(iVar9 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
          bVar20 = CARRY4(uVar13,param_6);
          uVar13 = uVar13 + param_6;
          iVar9 = iVar11 + (uint)bVar20;
          iVar11 = 0;
        } while (iVar9 == 0);
        iVar11 = (int)uVar23;
        if (param_6 == 0) goto LAB_1002aba4;
        lVar22 = uVar23 * CONCAT44(param_6,param_5);
        uVar7 = (uint)lVar22;
        uVar8 = param_2 - uVar7;
        uVar18 = (param_3 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(param_2 < uVar7);
        uVar23 = FUN_1000307c(param_6,0,uVar8,uVar18);
        lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_6;
        uVar7 = (uint)lVar22;
        uVar13 = uVar8 - uVar7;
        iVar9 = (uVar18 - ((int)(uVar23 >> 0x20) * param_6 + (int)((ulonglong)lVar22 >> 0x20))) -
                (uint)(uVar8 < uVar7);
        do {
          iVar10 = (int)(uVar23 >> 0x20);
          if ((iVar10 == 0) &&
             (lVar22 = (uVar23 & 0xffffffff) * (ulonglong)param_5,
             uVar7 = (uint)((ulonglong)lVar22 >> 0x20),
             uVar7 < uVar13 || uVar13 - uVar7 < (uint)((uint)lVar22 <= param_1))) break;
          uVar23 = CONCAT44(iVar10 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
          bVar20 = CARRY4(uVar13,param_6);
          uVar13 = uVar13 + param_6;
          iVar10 = iVar9 + (uint)bVar20;
          iVar9 = 0;
        } while (iVar10 == 0);
        lVar22 = uVar23 * CONCAT44(param_6,param_5);
        uVar13 = (uint)lVar22;
        uVar7 = (uVar8 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(param_1 < uVar13);
        uVar13 = param_1 - uVar13 >> iVar6 | uVar7 << (0x20U - iVar6 & 0xff);
        bVar20 = (int)(iVar6 - 0x20U) < 0;
        if (!bVar20) {
          uVar13 = uVar7 >> (iVar6 - 0x20U & 0xff);
        }
        uVar7 = uVar7 >> iVar6;
      }
      iVar6 = (int)uVar23;
      if (!bVar20) {
        uVar7 = 0;
      }
      uVar8 = (int)(uVar23 >> 0x20) + iVar11;
      if (param_9 != (uint *)0x0) {
        *param_9 = uVar13;
        param_9[1] = uVar7;
        param_9[2] = 0;
        param_9[3] = 0;
      }
    }
    else {
      iVar6 = LZCOUNT(param_7) + 0x20;
      if (param_8 != 0) {
        iVar6 = LZCOUNT(param_8);
      }
      if (iVar6 != 0) {
        uVar8 = -iVar6 & 0x3f;
        uVar18 = 0x20 - uVar8;
        uVar7 = param_3 >> uVar8 | param_4 << (uVar18 & 0xff);
        uVar13 = uVar8 - 0x20;
        bVar20 = -1 < (int)uVar13;
        if (bVar20) {
          uVar7 = param_4 >> (uVar13 & 0xff);
        }
        uVar17 = param_1 >> uVar8 | param_2 << (uVar18 & 0xff);
        if (bVar20) {
          uVar17 = param_2 >> (uVar13 & 0xff);
        }
        uVar18 = param_5 >> uVar8 | param_6 << (uVar18 & 0xff);
        uVar12 = param_4 >> uVar8;
        if (bVar20) {
          uVar18 = param_6 >> (uVar13 & 0xff);
          uVar12 = 0;
        }
        uVar13 = param_6 >> uVar8;
        uVar14 = param_3 >> (0x20U - iVar6 & 0xff) | param_4 << iVar6;
        uVar8 = param_2 >> uVar8;
        if (bVar20) {
          uVar13 = 0;
          uVar8 = 0;
        }
        uVar16 = iVar6 - 0x20;
        bVar20 = -1 < (int)uVar16;
        if (bVar20) {
          uVar14 = param_3 << (uVar16 & 0xff);
        }
        uVar8 = uVar8 | uVar14;
        uVar14 = param_7 >> (0x20U - iVar6 & 0xff) | param_8 << iVar6;
        uVar15 = param_7 << iVar6;
        if (bVar20) {
          uVar14 = param_7 << (uVar16 & 0xff);
          uVar15 = 0;
        }
        uVar18 = uVar18 | uVar15;
        uVar16 = param_3 << iVar6;
        if (bVar20) {
          uVar16 = 0;
        }
        uVar14 = uVar14 | uVar13;
        uVar17 = uVar17 | uVar16;
        iVar6 = LZCOUNT(uVar18) + 0x20;
        if (uVar14 != 0) {
          iVar6 = LZCOUNT(uVar14);
        }
        if (iVar6 != 0) {
          uVar16 = -iVar6 & 0x3f;
          uVar15 = 0x20 - iVar6;
          uVar19 = uVar17 >> uVar16 | uVar8 << (0x20 - uVar16 & 0xff);
          uVar13 = uVar16 - 0x20;
          if (-1 < (int)uVar13) {
            uVar19 = uVar8 >> (uVar13 & 0xff);
          }
          uVar16 = uVar8 >> uVar16;
          if (-1 < (int)uVar13) {
            uVar16 = 0;
          }
          uVar14 = uVar18 >> (uVar15 & 0xff) | uVar14 << iVar6;
          uVar13 = iVar6 - 0x20;
          bVar20 = -1 < (int)uVar13;
          uVar8 = uVar17 >> (uVar15 & 0xff) | uVar8 << iVar6;
          if (bVar20) {
            uVar8 = uVar17 << (uVar13 & 0xff);
            uVar14 = uVar18 << (uVar13 & 0xff);
          }
          uVar18 = uVar18 << iVar6;
          uVar12 = uVar7 >> (uVar15 & 0xff) | uVar12 << iVar6;
          if (bVar20) {
            uVar12 = uVar7 << (uVar13 & 0xff);
          }
          uVar7 = uVar7 << iVar6;
          if (bVar20) {
            uVar7 = 0;
          }
          uVar7 = uVar19 | uVar7;
          uVar12 = uVar12 | uVar16;
          uVar17 = uVar17 << iVar6;
          if (bVar20) {
            uVar17 = 0;
            uVar18 = 0;
          }
        }
        if (uVar14 != 0) {
          uVar23 = FUN_1000307c(uVar14,0,uVar7,uVar12);
          lVar22 = (uVar23 & 0xffffffff) * (ulonglong)uVar14;
          uVar13 = (uint)lVar22;
          uVar16 = uVar7 - uVar13;
          iVar6 = (uVar12 - ((int)(uVar23 >> 0x20) * uVar14 + (int)((ulonglong)lVar22 >> 0x20))) -
                  (uint)(uVar7 < uVar13);
          do {
            iVar11 = (int)(uVar23 >> 0x20);
            if ((iVar11 == 0) &&
               (lVar22 = (uVar23 & 0xffffffff) * (ulonglong)uVar18,
               uVar13 = (uint)((ulonglong)lVar22 >> 0x20),
               uVar13 < uVar16 || uVar16 - uVar13 < (uint)((uint)lVar22 <= uVar8))) break;
            uVar23 = CONCAT44(iVar11 - (uint)((int)uVar23 == 0),(int)uVar23 + -1);
            bVar20 = CARRY4(uVar16,uVar14);
            uVar16 = uVar16 + uVar14;
            iVar11 = iVar6 + (uint)bVar20;
            iVar6 = 0;
          } while (iVar11 == 0);
          if (uVar14 != 0) {
            lVar22 = uVar23 * CONCAT44(uVar14,uVar18);
            uVar13 = (uint)lVar22;
            uVar12 = uVar8 - uVar13;
            uVar8 = (uVar7 - (int)((ulonglong)lVar22 >> 0x20)) - (uint)(uVar8 < uVar13);
            uVar24 = FUN_1000307c(uVar14,0,uVar12,uVar8);
            lVar22 = (uVar24 & 0xffffffff) * (ulonglong)uVar14;
            uVar7 = (uint)lVar22;
            uVar13 = uVar12 - uVar7;
            iVar6 = (uVar8 - ((int)(uVar24 >> 0x20) * uVar14 + (int)((ulonglong)lVar22 >> 0x20))) -
                    (uint)(uVar12 < uVar7);
            do {
              iVar11 = (int)(uVar24 >> 0x20);
              if ((iVar11 == 0) &&
                 (lVar22 = (uVar24 & 0xffffffff) * (ulonglong)uVar18,
                 uVar7 = (uint)((ulonglong)lVar22 >> 0x20),
                 uVar7 < uVar13 || uVar13 - uVar7 < (uint)((uint)lVar22 <= uVar17))) break;
              uVar24 = CONCAT44(iVar11 - (uint)((int)uVar24 == 0),(int)uVar24 + -1);
              bVar20 = CARRY4(uVar13,uVar14);
              uVar13 = uVar13 + uVar14;
              iVar11 = iVar6 + (uint)bVar20;
              iVar6 = 0;
            } while (iVar11 == 0);
            iVar6 = (int)uVar24;
            uVar8 = (int)(uVar24 >> 0x20) + (int)uVar23;
            uVar23 = (ulonglong)param_5 * (uVar24 & 0xffffffff);
            uVar7 = (uint)uVar23;
            uVar2 = (ulonglong)param_7 * (uVar24 & 0xffffffff);
            uVar13 = (uint)uVar2;
            lVar4 = (ulonglong)param_6 * (uVar24 & 0xffffffff) + (uVar23 >> 0x20);
            uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
            lVar22 = (ulonglong)param_5 * (ulonglong)uVar8;
            uVar18 = (uint)((ulonglong)lVar22 >> 0x20);
            lVar5 = (ulonglong)param_8 * (uVar24 & 0xffffffff) + (uVar2 >> 0x20);
            uVar15 = (uint)((ulonglong)lVar5 >> 0x20);
            uVar17 = (uint)(lVar4 + lVar22);
            lVar3 = (ulonglong)param_7 * (ulonglong)uVar8;
            uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
            lVar22 = (ulonglong)param_6 * (ulonglong)uVar8 +
                     (ulonglong)
                     CONCAT14(CARRY4(uVar18,uVar14) ||
                              CARRY4(uVar18 + uVar14,(uint)CARRY4((uint)lVar4,(uint)lVar22)),
                              (int)((ulonglong)(lVar4 + lVar22) >> 0x20));
            uVar16 = (uint)((ulonglong)lVar22 >> 0x20);
            uVar14 = (uint)(lVar5 + lVar3);
            lVar4 = lVar22 + CONCAT44(uVar14,uVar13);
            uVar18 = (uint)((ulonglong)lVar4 >> 0x20);
            iVar11 = -(uint)(CARRY4(uVar14,uVar16) ||
                            CARRY4(uVar14 + uVar16,(uint)CARRY4((uint)lVar22,uVar13)));
            if ((((ulonglong)param_8 * (ulonglong)uVar8 +
                  (ulonglong)
                  CONCAT14(CARRY4(uVar15,uVar12) ||
                           CARRY4(uVar15 + uVar12,(uint)CARRY4((uint)lVar5,(uint)lVar3)),
                           (int)((ulonglong)(lVar5 + lVar3) >> 0x20)) != CONCAT44(iVar11,iVar11)) ||
                (param_4 <= uVar18 && (uint)((uint)lVar4 <= param_3) <= param_4 - uVar18)) ||
               ((lVar4 == CONCAT44(param_4,param_3) &&
                (param_2 <= uVar17 && (uint)(uVar7 <= param_1) <= param_2 - uVar17)))) {
              bVar21 = param_5 <= uVar7;
              uVar7 = uVar7 - param_5;
              uVar13 = uVar17 - param_6;
              bVar20 = param_6 < uVar17;
              uVar17 = (uVar17 - param_6) - (uint)!bVar21;
              uVar13 = -((bVar20 || uVar13 < bVar21) ^ 1);
              lVar4 = lVar4 + CONCAT44((uVar13 - param_8) - (uint)(uVar13 < param_7),
                                       uVar13 - param_7);
              bVar20 = iVar6 == 0;
              iVar6 = iVar6 + -1;
              uVar8 = uVar8 - bVar20;
            }
            if (param_9 != (uint *)0x0) {
              uVar13 = param_3 - (uint)lVar4;
              uVar18 = (uVar17 < param_2 || param_2 - uVar17 < (uint)(uVar7 <= param_1)) ^ 1;
              *param_9 = param_1 - uVar7;
              param_9[1] = (param_2 - uVar17) - (uint)(uVar7 > param_1);
              param_9[2] = uVar13 - uVar18;
              param_9[3] = ((param_4 - (int)((ulonglong)lVar4 >> 0x20)) -
                           (uint)(param_3 < (uint)lVar4)) - (uint)(uVar13 < uVar18);
            }
            goto LAB_1002a52a;
          }
        }
        goto LAB_1002aba4;
      }
      if (param_9 != (uint *)0x0) {
        bVar20 = param_2 - param_6 < (uint)(param_5 <= param_1);
        *param_9 = param_1 - param_5;
        param_9[1] = (param_2 - param_6) - (uint)(param_5 > param_1);
        param_9[2] = (param_3 - param_7) - (uint)(param_6 >= param_2 && !bVar20);
        param_9[3] = (param_4 - param_8) -
                     (uint)(param_3 <= param_7 &&
                           (uint)(param_6 < param_2 || bVar20) <= param_3 - param_7);
      }
      uVar8 = 0;
      iVar6 = 1;
    }
  }
  else {
    if (param_9 != (uint *)0x0) {
      *param_9 = param_1;
      param_9[1] = param_2;
      param_9[2] = param_3;
      param_9[3] = param_4;
    }
    iVar6 = 0;
    uVar8 = 0;
  }
LAB_1002a52a:
  return CONCAT44(uVar8,iVar6);
}

