
/* WARNING: Removing unreachable block (ram,0x00445cf4) */
/* WARNING: Removing unreachable block (ram,0x00445600) */
/* WARNING: Removing unreachable block (ram,0x004459f0) */
/* WARNING: Removing unreachable block (ram,0x004459dc) */

ulonglong FUN_00445600(double *param_1,double *param_2,int param_3,ulonglong param_4,
                      longlong param_5)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  ulonglong uVar4;
  longlong lVar5;
  uint *puVar6;
  double *pdVar7;
  ulonglong uVar8;
  double *pdVar9;
  uint uVar11;
  double *pdVar10;
  byte bVar13;
  int iVar12;
  int iVar14;
  ulonglong uVar15;
  int iVar16;
  ulonglong uVar17;
  uint uVar18;
  int iVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  double dVar22;
  double dVar23;
  double dVar24;
  uint uVar25;
  double dVar26;
  double dVar27;
  char cVar28;
  int local_res52b;
  uint local_res5cb [21];
  double local_res61f [20];
  double local_res6bf [19];
  double adStackX_757 [105];
  
  uVar1 = *(uint *)(_L__anon_973082622 + param_5 * 4);
  uVar15 = (ulonglong)uVar1;
  iVar14 = ((param_3 + -3) * 0x10000 >> 0x10) / 0x18;
  uVar17 = param_4 - 1;
  iVar14 = (((param_3 + -3 + iVar14 * -0x18) * 0x10000 >> 0x1f) + iVar14) * 0x10000 >> 0x10;
  uVar21 = 0;
  if (0 < iVar14) {
    uVar21 = (longlong)iVar14;
  }
  uVar18 = (int)uVar21 * -0x18 + param_3;
  if (-1 < (int)(uVar1 + (int)uVar17)) {
    pdVar9 = local_res61f;
    dVar22 = (double)fzerod();
    uVar4 = uVar21 - uVar17;
    uVar8 = uVar15 + param_4 & 0xffffffff;
    do {
      dVar26 = dVar22;
      if ((uint)uVar4 < 0x80000000) {
        local_res5cb[0] = *(uint *)(_L__anon_973084010 + (uVar4 & 0xffffffff) * 4);
        dVar26 = (double)(int)local_res5cb[0];
      }
      *pdVar9 = dVar26;
      uVar4 = uVar4 + 1;
      uVar8 = uVar8 - 1;
      pdVar9 = pdVar9 + 1;
    } while (uVar8 != 0);
  }
  uVar20 = 0;
  uVar4 = (ulonglong)uVar18 - 0x18;
  uVar8 = 0;
  if (0 < (int)uVar1) {
    uVar8 = uVar15;
  }
  pdVar9 = local_res61f + (uVar17 & 0xffffffff);
  dVar22 = (double)fzerod();
  do {
    uVar17 = param_4 & 0xffffffff;
    pdVar7 = param_1;
    pdVar10 = pdVar9;
    dVar26 = dVar22;
    do {
      dVar26 = dVar26 + *pdVar7 * *pdVar10;
      pdVar10 = pdVar10 + -1;
      uVar17 = uVar17 - 1;
      pdVar7 = pdVar7 + 1;
    } while (uVar17 != 0);
    adStackX_757[uVar20 + 1] = dVar26;
    uVar20 = uVar20 + 1;
    pdVar9 = pdVar9 + 1;
  } while (uVar20 != (uVar8 + 1 & 0xffffffff));
  iVar16 = (int)(0x18 - (ulonglong)uVar18);
  iVar14 = -0x3e6 - uVar18;
  if (iVar16 < (int)(-0x3e6 - uVar18)) {
    iVar14 = iVar16;
  }
  if ((int)uVar18 < 0x418) {
    dVar22 = (double)((uVar4 << 0x34) + 0x3ff0000000000000);
  }
  else {
    dVar22 = INFINITY;
  }
  if ((int)uVar18 < -0x41b) {
    dVar26 = (double)fzerod();
  }
  else {
    dVar26 = (double)((0x10000000000000U >> ((char)iVar14 - 1U & 0x3f)) + 1 >> 1 &
                     ~(ulonglong)(iVar14 == 0x35));
  }
  if (-999 < (int)uVar18) {
    dVar26 = (double)(0x3ff0000000000000 - (0x18 - (ulonglong)uVar18 << 0x34));
  }
  bVar13 = 0x30 - (char)uVar18;
  if ((int)uVar18 < 0x18) {
    dVar22 = dVar26;
  }
  uVar25 = 0x3fffff;
  if ((int)uVar4 == 1) {
    uVar25 = 0x7fffff;
  }
  local_res52b = 0x1000000;
  dVar26 = (double)fzerod();
  do {
    uVar17 = uVar15 & 0xffffffff;
    lVar5 = uVar17 * 8;
    dVar23 = adStackX_757[uVar17 + 1];
    iVar14 = (int)uVar15;
    if (iVar14 != 0) {
      puVar6 = local_res5cb;
      do {
        puVar6 = puVar6 + 1;
        dVar27 = (double)(int)((ulonglong)(longlong)(dVar23 * 5.9604644775390625e-08) >> 0x20);
        dVar24 = *(double *)((longlong)adStackX_757 + lVar5);
        *puVar6 = (uint)((ulonglong)(longlong)(dVar23 + dVar27 * -16777216.0) >> 0x20);
        dVar23 = dVar24 + dVar27;
        lVar5 = lVar5 + -8;
      } while (lVar5 != 0);
    }
    FUN_004465d8();
    dVar24 = floor(dVar23 * 0.125);
    dVar23 = dVar23 + dVar24 * -8.0;
    uVar11 = (uint)((ulonglong)(longlong)dVar23 >> 0x20);
    uVar8 = (ulonglong)uVar11;
    dVar23 = dVar23 - (double)(int)uVar11;
    if ((int)uVar18 < 0x19) {
      if ((int)uVar4 == 0) {
        iVar16 = (int)local_res5cb[uVar17] >> 0x17;
        goto joined_r0x00445ae8;
      }
      cVar28 = (dVar23 < 0.5) + (0.5 < dVar23) * '\x02' + NAN(dVar23) * '\x03';
      if (cVar28 == '\0' || cVar28 == '\x02') {
        uVar8 = uVar8 + 1;
        if (iVar14 != 0) {
          iVar16 = 2;
          goto LAB_00445af4;
        }
        dVar23 = 1.0 - dVar23;
        goto LAB_00445b90;
      }
      iVar16 = 0;
    }
    else {
      lVar5 = (longlong)((int)local_res5cb[uVar17] >> (bVar13 & 0x1f));
      uVar8 = lVar5 + uVar8;
      uVar11 = local_res5cb[uVar17] - (int)(lVar5 << (bVar13 & 0x1f));
      local_res5cb[uVar17] = uVar11;
      iVar16 = (int)uVar11 >> (0x2fU - (char)uVar18 & 0x1f);
joined_r0x00445ae8:
      if (0 < iVar16) {
        uVar8 = uVar8 + 1;
LAB_00445af4:
        bVar2 = false;
        uVar20 = uVar17;
        puVar6 = local_res5cb + 1;
        do {
          while( true ) {
            iVar12 = 0xffffff;
            if ((bVar2) || (iVar12 = local_res52b, *puVar6 != 0)) break;
            bVar2 = false;
            uVar20 = uVar20 - 1;
            puVar6 = puVar6 + 1;
            bVar3 = true;
            if (uVar20 == 0) goto LAB_00445b50;
          }
          bVar3 = false;
          *puVar6 = iVar12 - *puVar6;
          bVar2 = true;
          uVar20 = uVar20 - 1;
          puVar6 = puVar6 + 1;
        } while (uVar20 != 0);
LAB_00445b50:
        if (0x18 < (int)uVar18) {
          local_res5cb[uVar17] = local_res5cb[uVar17] & uVar25;
        }
        if (iVar16 == 2) {
          dVar24 = 1.0 - dVar23;
          dVar23 = dVar24 - dVar22;
          if (bVar3) {
            dVar23 = dVar24;
          }
LAB_00445b90:
          iVar16 = 2;
        }
      }
    }
    cVar28 = (dVar23 < dVar26) + (dVar26 < dVar23) * '\x02' + (NAN(dVar23) || NAN(dVar26)) * '\x03';
    if ((cVar28 == '\x01' || cVar28 == '\x02') || cVar28 == '\x03') {
      FUN_004465d8();
      cVar28 = (dVar23 < 16777216.0) + (16777216.0 < dVar23) * '\x02' + NAN(dVar23) * '\x03';
      if (cVar28 == '\0' || cVar28 == '\x02') {
        uVar25 = (uint)((ulonglong)(longlong)(dVar23 * 5.9604644775390625e-08) >> 0x20);
        local_res5cb[uVar17 + 1] =
             (uint)((ulonglong)(longlong)(dVar23 + (double)(int)uVar25 * -16777216.0) >> 0x20);
        uVar15 = uVar15 + 1;
        local_res5cb[(uVar15 & 0xffffffff) + 1] = uVar25;
        uVar4 = (ulonglong)uVar18;
      }
      else {
        local_res5cb[uVar17 + 1] = (uint)((ulonglong)(longlong)dVar23 >> 0x20);
      }
      goto LAB_00445ddc;
    }
    if ((int)uVar1 < iVar14) {
      uVar11 = 0;
      puVar6 = local_res5cb + uVar17;
      uVar20 = uVar17;
      do {
        uVar20 = uVar20 - 1;
        uVar11 = *puVar6 | uVar11;
        puVar6 = puVar6 + -1;
      } while ((longlong)(int)uVar1 < (longlong)uVar20);
      if (uVar11 != 0) {
        do {
          uVar15 = uVar15 - 1;
          uVar4 = uVar4 - 0x18;
        } while (local_res5cb[(uVar15 & 0xffffffff) + 1] == 0);
LAB_00445ddc:
        uVar18 = (uint)uVar4;
        iVar14 = (int)uVar15;
        if ((int)uVar18 < 0) {
          iVar12 = (int)-uVar4;
          if (uVar18 < 0xfffffc02) {
            if (uVar18 < 0xfffffbcd) {
              dVar22 = (double)fzerod();
            }
            else {
              iVar19 = -0x3fe - uVar18;
              if (iVar12 < (int)(-0x3fe - uVar18)) {
                iVar19 = iVar12;
              }
              dVar22 = (double)((0x10000000000000U >> ((char)iVar19 - 1U & 0x3f)) + 1 >> 1 &
                               ~(ulonglong)(iVar19 == 0x35));
            }
          }
          else {
            dVar22 = (double)(0x3ff0000000000000 - (-uVar4 << 0x34));
          }
        }
        else if (uVar18 < 0x400) {
          dVar22 = (double)((uVar4 << 0x34) + 0x3ff0000000000000);
        }
        else {
          dVar22 = INFINITY;
        }
        if (-1 < iVar14) {
          uVar21 = uVar15 & 0xffffffff;
          lVar5 = uVar21 << 2;
          pdVar9 = adStackX_757 + uVar21 + 1;
          do {
            *pdVar9 = dVar22 * (double)*(int *)((longlong)local_res5cb + lVar5 + 4);
            dVar22 = dVar22 * 5.9604644775390625e-08;
            lVar5 = lVar5 + -4;
            pdVar9 = pdVar9 + -1;
          } while (lVar5 != -4);
          pdVar9 = adStackX_757 + uVar21 + 1;
          dVar22 = (double)fzerod();
          do {
            uVar4 = uVar15 - uVar21;
            uVar17 = uVar4;
            if ((int)uVar1 < (int)uVar4) {
              uVar17 = (ulonglong)uVar1;
            }
            dVar26 = dVar22;
            if (-1 < (int)uVar17) {
              uVar17 = uVar17 + 1 & 0xffffffff;
              pdVar7 = (double *)&_L__anon_973084051;
              pdVar10 = pdVar9;
              do {
                dVar26 = dVar26 + *pdVar7 * *pdVar10;
                pdVar10 = pdVar10 + 1;
                uVar17 = uVar17 - 1;
                pdVar7 = pdVar7 + 1;
              } while (uVar17 != 0);
            }
            local_res6bf[uVar4 & 0xffffffff] = dVar26;
            pdVar9 = pdVar9 + -1;
            bVar2 = 0 < (longlong)uVar21;
            uVar21 = uVar21 - 1;
          } while (bVar2);
        }
        if (param_5 - 1U < 2) {
          if (iVar14 < 0) {
            dVar22 = (double)fzerod();
          }
          else {
            lVar5 = (uVar15 & 0xffffffff) << 3;
            dVar22 = (double)fzerod();
            do {
              pdVar9 = (double *)((longlong)local_res6bf + lVar5);
              lVar5 = lVar5 + -8;
              dVar22 = dVar22 + *pdVar9;
            } while (lVar5 != -8);
          }
          dVar26 = -dVar22;
          if (iVar16 == 0) {
            dVar26 = dVar22;
          }
          *param_2 = dVar26;
          local_res6bf[0] = local_res6bf[0] - dVar22;
          if (0 < iVar14) {
            pdVar9 = local_res6bf;
            lVar5 = (uVar15 + 1 & 0xffffffff) - 1;
            do {
              pdVar9 = pdVar9 + 1;
              local_res6bf[0] = local_res6bf[0] + *pdVar9;
              lVar5 = lVar5 + -1;
            } while (lVar5 != 0);
          }
          dVar22 = -local_res6bf[0];
          if (iVar16 == 0) {
            dVar22 = local_res6bf[0];
          }
          param_2[1] = dVar22;
          return uVar8 & 7;
        }
        if (param_5 == 0) {
          if (iVar14 < 0) {
            dVar22 = (double)fzerod();
          }
          else {
            lVar5 = (uVar15 & 0xffffffff) << 3;
            dVar22 = (double)fzerod();
            do {
              pdVar9 = (double *)((longlong)local_res6bf + lVar5);
              lVar5 = lVar5 + -8;
              dVar22 = dVar22 + *pdVar9;
            } while (lVar5 != -8);
          }
          dVar26 = -dVar22;
          if (iVar16 == 0) {
            dVar26 = dVar22;
          }
          *param_2 = dVar26;
          return uVar8 & 7;
        }
        dVar22 = (double)fzerod();
        if (0 < iVar14) {
          uVar15 = uVar15 & 0xffffffff;
          pdVar7 = local_res6bf + uVar15;
          uVar21 = uVar15 + 1;
          dVar26 = local_res6bf[uVar15];
          pdVar9 = pdVar7;
          do {
            pdVar10 = pdVar9 + -1;
            dVar23 = *pdVar10 + dVar26;
            *pdVar9 = dVar26 + (*pdVar10 - dVar23);
            *pdVar10 = dVar23;
            uVar21 = uVar21 - 1;
            dVar26 = dVar23;
            pdVar9 = pdVar10;
          } while (1 < uVar21);
          if (iVar14 != 1) {
            uVar21 = uVar15 + 1;
            dVar22 = local_res6bf[uVar15];
            pdVar9 = pdVar7;
            do {
              pdVar10 = pdVar9 + -1;
              dVar26 = *pdVar10 + dVar22;
              *pdVar9 = dVar22 + (*pdVar10 - dVar26);
              *pdVar10 = dVar26;
              uVar21 = uVar21 - 1;
              dVar22 = dVar26;
              pdVar9 = pdVar10;
            } while (2 < uVar21);
            uVar15 = uVar15 + 1;
            dVar22 = (double)fzerod();
            do {
              dVar22 = dVar22 + *pdVar7;
              uVar15 = uVar15 - 1;
              pdVar7 = pdVar7 + -1;
            } while (2 < uVar15);
          }
        }
        if (iVar16 == 0) {
          *param_2 = local_res6bf[0];
          param_2[1] = local_res6bf[1];
          param_2[2] = dVar22;
          return uVar8 & 7;
        }
        *param_2 = -local_res6bf[0];
        param_2[1] = -local_res6bf[1];
        param_2[2] = -dVar22;
        return uVar8 & 7;
      }
    }
    puVar6 = local_res5cb + (int)uVar1;
    uVar8 = uVar15;
    do {
      uVar11 = *puVar6;
      uVar8 = uVar8 + 1;
      puVar6 = puVar6 + -1;
    } while (uVar11 == 0);
    lVar5 = param_4 + uVar15;
    do {
      uVar20 = uVar17 + 1;
      pdVar7 = local_res61f + (int)lVar5;
      local_res61f[uVar17 + (param_4 & 0xffffffff)] =
           (double)*(int *)(_L__anon_973084010 + uVar20 * 4 + (uVar21 & 0xffff) * 4);
      uVar15 = param_4 & 0xffffffff;
      pdVar9 = param_1;
      dVar23 = dVar26;
      do {
        dVar23 = dVar23 + *pdVar9 * *pdVar7;
        pdVar7 = pdVar7 + -1;
        uVar15 = uVar15 - 1;
        pdVar9 = pdVar9 + 1;
      } while (uVar15 != 0);
      adStackX_757[uVar17 + 2] = dVar23;
      lVar5 = lVar5 + 1;
      uVar17 = uVar20;
      uVar15 = uVar8;
    } while (uVar20 < (ulonglong)(longlong)(int)uVar8);
  } while( true );
}

