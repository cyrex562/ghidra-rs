
uint FUN_14004fbe0(byte *param_1,longlong *param_2,uint *param_3,uint *param_4,
                  undefined1 (*param_5) [16])

{
  byte bVar1;
  double dVar2;
  double dVar3;
  uint uVar4;
  longlong lVar5;
  byte *pbVar6;
  uint uVar7;
  lconv *plVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  double *pdVar11;
  undefined8 *puVar12;
  undefined8 *puVar13;
  byte *pbVar14;
  byte *pbVar15;
  undefined8 *puVar16;
  int *piVar17;
  undefined1 *puVar18;
  int *piVar19;
  byte *pbVar20;
  uint uVar21;
  ulonglong uVar22;
  uint uVar23;
  int iVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  int iVar28;
  int iVar29;
  uint *puVar30;
  uint uVar31;
  uint uVar32;
  uint uVar33;
  longlong lVar34;
  uint *puVar35;
  uint uVar36;
  byte bVar37;
  uint uVar38;
  int iVar39;
  int iVar40;
  undefined8 uVar41;
  byte *pbVar42;
  bool bVar43;
  undefined4 extraout_XMM0_Da;
  undefined4 extraout_XMM0_Db;
  int local_19c;
  undefined8 *local_198;
  undefined8 *local_190;
  uint local_188;
  uint local_184;
  int local_180;
  uint local_17c;
  uint local_178;
  uint local_174;
  ulonglong local_170;
  uint *local_168;
  byte *local_160;
  byte *local_158;
  longlong *local_150;
  undefined8 local_148;
  undefined8 *local_140;
  uint local_138;
  uint local_134;
  double local_130;
  uint local_124;
  uint *local_120;
  byte *local_118;
  undefined8 *local_110;
  undefined8 local_108;
  ulonglong local_100;
  uint local_f4;
  uint local_f0;
  uint local_ec [43];
  
  plVar8 = localeconv();
  pbVar14 = (byte *)plVar8->decimal_point;
  puVar9 = (undefined8 *)FUN_14000f200((longlong)pbVar14);
  local_ec[0] = 0;
  local_130 = 0.0;
  local_110 = (undefined8 *)0x0;
  uVar7 = *param_3;
  uVar22 = (ulonglong)uVar7;
  local_118 = param_1;
  do {
    do {
      pbVar15 = local_118;
      local_118 = pbVar15 + 1;
      bVar1 = *pbVar15;
    } while (bVar1 - 9 < 5);
    local_168 = param_3;
    if (0x2a < bVar1) {
      if (bVar1 == 0x2b) {
        uVar41 = 0;
      }
      else {
        if (bVar1 != 0x2d) goto LAB_14004fd99;
        uVar41 = 1;
      }
      bVar1 = *local_118;
      if (bVar1 == 0) goto LAB_14004fcf7;
      goto LAB_14004fda4;
    }
  } while (bVar1 == 0x20);
  if (bVar1 == 0) {
LAB_14004fcf7:
    local_ec[0] = 6;
LAB_14004fcfe:
    uVar41 = 0;
    local_118 = param_1;
    goto LAB_14004fd05;
  }
LAB_14004fd99:
  uVar41 = 0;
  local_118 = pbVar15;
LAB_14004fda4:
  uVar32 = (uint)uVar41;
  bVar37 = bVar1;
  local_100 = uVar22;
  if (bVar1 == 0x30) {
    if ((local_118[1] | 0x20) == 0x78) {
      local_ec[0] = FUN_140053110((longlong *)&local_118,param_3,param_4,(longlong *)&local_110,
                                  uVar32);
      uVar7 = (uint)local_100;
      if (local_ec[0] != 6) goto LAB_14004fd05;
      goto LAB_14004fcfe;
    }
    do {
      local_118 = local_118 + 1;
      bVar37 = *local_118;
    } while (bVar37 == 0x30);
    if (bVar37 == 0) goto LAB_14004fd05;
  }
  pbVar15 = local_118;
  uVar27 = (uint)(char)bVar37;
  uVar26 = 0;
  if ((byte)(bVar37 - 0x30) < 10) {
    uVar21 = 0;
    uVar23 = 0;
    uVar36 = 0;
    do {
      local_118 = local_118 + 1;
      if (uVar36 < 9) {
        uVar23 = (uVar27 + uVar23 * 10) - 0x30;
      }
      else if (uVar36 < 0x10) {
        uVar21 = (uVar27 + uVar21 * 10) - 0x30;
      }
      uVar36 = uVar36 + 1;
      bVar37 = *local_118;
      uVar27 = (uint)(char)bVar37;
    } while ((byte)(bVar37 - 0x30) < 10);
  }
  else {
    uVar36 = 0;
    uVar23 = 0;
    uVar21 = 0;
  }
  local_174 = param_3[4];
  uVar22 = (ulonglong)local_174;
  if (bVar37 == *pbVar14) {
    lVar34 = 1;
    bVar37 = pbVar14[1];
    while (bVar37 != 0) {
      uVar22 = 0;
      if (local_118[lVar34] != bVar37) goto LAB_14004fecc;
      lVar5 = lVar34 + 1;
      lVar34 = lVar34 + 1;
      bVar37 = pbVar14[lVar5];
    }
    uVar27 = (uint)(char)local_118[lVar34];
    uVar38 = 0;
    local_160 = param_1;
    if (uVar36 == 0) {
      pbVar14 = (byte *)0x0;
      uVar38 = 0;
      pbVar20 = local_118 + lVar34;
      if (local_118[lVar34] == 0x30) {
        pbVar20 = local_118 + lVar34;
        uVar38 = 0;
        do {
          pbVar20 = pbVar20 + 1;
          uVar38 = uVar38 + 1;
          uVar27 = (uint)(char)*pbVar20;
        } while (uVar27 == 0x30);
      }
      local_118 = pbVar20;
      uVar33 = 0;
      local_134 = 0;
      uVar26 = 0;
      uVar31 = uVar38;
      local_158 = local_118;
      if (uVar27 - 0x31 < 9) goto LAB_14004ff96;
    }
    else {
      uVar31 = 0;
      uVar26 = uVar36;
      local_158 = pbVar15;
      local_118 = local_118 + lVar34;
      while (pbVar14 = (byte *)(ulonglong)uVar26, uVar27 - 0x30 < 10) {
        uVar33 = uVar31;
LAB_14004ff96:
        uVar31 = uVar33 + 1;
        iVar28 = uVar27 - 0x30;
        uVar26 = (uint)pbVar14;
        if (iVar28 != 0) {
          uVar38 = uVar38 + uVar31;
          if (0 < (int)uVar33) {
            uVar27 = uVar26;
            if (uVar33 == 1) {
LAB_14005003e:
              uVar31 = uVar21 * 10;
              if (0xf < (int)uVar27) {
                uVar31 = uVar21;
              }
              if ((int)uVar27 < 9) {
                uVar23 = uVar23 * 10;
              }
              else {
                uVar21 = uVar31;
              }
            }
            else {
              uVar31 = uVar33 & 0x7ffffffe;
              uVar27 = uVar21;
              do {
                iVar29 = (int)pbVar14;
                uVar25 = uVar27 * 10;
                if (0xf < iVar29) {
                  uVar25 = uVar27;
                }
                uVar4 = uVar23 * 10;
                if (iVar29 < 9) {
                  uVar21 = uVar27;
                }
                else {
                  uVar21 = uVar25;
                  uVar4 = uVar23;
                }
                uVar21 = uVar21 * 10;
                if (0xe < iVar29) {
                  uVar21 = uVar25;
                }
                uVar23 = uVar4 * 10;
                if (7 < iVar29) {
                  uVar23 = uVar4;
                }
                pbVar14 = (byte *)(ulonglong)(iVar29 + 2U);
                if (iVar29 < 8) {
                  uVar21 = uVar27;
                }
                uVar31 = uVar31 - 2;
                uVar27 = uVar21;
              } while (uVar31 != 0);
              uVar27 = iVar29 + 2U;
              local_108 = local_118;
              if ((uVar33 & 1) != 0) goto LAB_14005003e;
            }
            uVar26 = uVar26 + uVar33;
          }
          uVar27 = uVar26 + 1;
          if ((int)uVar26 < 9) {
            uVar23 = iVar28 + uVar23 * 10;
            uVar31 = 0;
            uVar26 = uVar27;
          }
          else {
            uVar31 = 0;
            bVar43 = uVar26 < 0x10;
            uVar26 = uVar27;
            if (bVar43) {
              uVar21 = iVar28 + uVar21 * 10;
            }
          }
        }
        uVar27 = (uint)(char)local_118[1];
        local_118 = local_118 + 1;
      }
      local_134 = 0;
      pbVar15 = local_158;
      uVar26 = uVar38;
    }
  }
  else {
LAB_14004fecc:
    local_134 = (uint)CONCAT71((int7)(uVar22 >> 8),1);
    pbVar14 = (byte *)(ulonglong)uVar36;
    uVar31 = 0;
  }
  pbVar20 = local_118;
  uVar38 = (uint)pbVar14;
  pbVar6 = pbVar20;
  local_150 = param_2;
  local_148 = uVar41;
  local_140 = puVar9;
  local_120 = param_4;
  if ((uVar27 & 0xffffffdf) != 0x45) goto joined_r0x00014005022f;
  if (((bVar1 != 0x30) && (uVar38 == 0)) && (uVar31 == 0)) {
    local_ec[0] = 6;
    local_118 = param_1;
LAB_1400500e4:
    uVar7 = (uint)local_100;
    param_2 = local_150;
    uVar41 = local_148;
    goto LAB_14004fd05;
  }
  bVar37 = local_118[1];
  uVar22 = CONCAT71((int7)((ulonglong)param_1 >> 8),1);
  if (bVar37 == 0x2b) {
LAB_14005014f:
    bVar37 = local_118[2];
    pbVar42 = local_118 + 2;
  }
  else {
    pbVar42 = local_118 + 1;
    if (bVar37 == 0x2d) {
      uVar22 = 0;
      goto LAB_14005014f;
    }
  }
  local_118 = pbVar42;
  uVar27 = (uint)(char)bVar37;
  param_1 = pbVar20;
  if (9 < (byte)(bVar37 - 0x30)) {
joined_r0x00014005022f:
    pbVar20 = param_1;
    local_118 = pbVar6;
    iVar28 = 0;
    if (uVar38 != 0) goto LAB_140050104;
LAB_140050235:
    if (bVar1 == 0x30) {
      goto LAB_14004fd05;
    }
    if (uVar31 == 0) {
      if ((char)local_134 == '\0') goto switchD_140050271_caseD_4a;
      switch(uVar27) {
      case 0x49:
      case 0x69:
        uVar10 = FUN_140052f40(&local_118,&DAT_140065e30);
        if ((int)uVar10 == 0) goto switchD_140050271_caseD_4a;
        local_118 = local_118 + -1;
        uVar41 = FUN_140052f40(&local_118,(byte *)"inity");
        if ((int)uVar41 == 0) {
          local_118 = local_118 + 1;
        }
        local_ec[0] = 3;
        bVar43 = false;
        puVar35 = local_120;
        goto LAB_140051349;
      case 0x4e:
      case 0x6e:
        uVar10 = FUN_140052f40(&local_118,&DAT_140065e39);
        puVar35 = local_120;
        if ((int)uVar10 != 0) {
          local_ec[0] = 4;
          *local_120 = local_168[2] + 1;
          bVar43 = false;
          if (*local_118 == 0x28) {
            uVar41 = FUN_140053970((longlong *)&local_118,local_168,(uint *)param_5);
            local_ec[0] = (uint)uVar41;
          }
          goto LAB_140051349;
        }
      default:
switchD_140050271_caseD_4a:
        local_ec[0] = 6;
        local_118 = pbVar20;
      }
    }
    uVar7 = (uint)local_100;
    goto LAB_14004fd05;
  }
  if (bVar37 == 0x30) {
    do {
      local_118 = local_118 + 1;
      uVar27 = (uint)(char)*local_118;
    } while (uVar27 == 0x30);
  }
  pbVar6 = local_118;
  if (8 < uVar27 - 0x31) goto joined_r0x00014005022f;
  iVar29 = uVar27 - 0x30;
  uVar27 = (uint)(char)local_118[1];
  if ((byte)(local_118[1] - 0x30) < 10) {
    local_158 = (byte *)CONCAT44(local_158._4_4_,(int)uVar22);
    local_160 = (byte *)CONCAT44(local_160._4_4_,uVar26);
    pbVar42 = local_118 + 2;
    do {
      uVar33 = uVar27;
      iVar28 = iVar29;
      local_118 = pbVar42;
      iVar29 = uVar33 + iVar28 * 10 + -0x30;
      uVar27 = (uint)(char)*local_118;
      pbVar42 = local_118 + 1;
    } while ((byte)(*local_118 - 0x30) < 10);
    bVar43 = 0x4e4f < (int)(uVar33 + iVar28 * 10);
    uVar22 = uVar22 & 0xffffffff;
    pbVar42 = local_118 + -1;
  }
  else {
    bVar43 = false;
    pbVar42 = local_118;
    local_118 = local_118 + 1;
  }
  if (bVar43) {
    iVar29 = 19999;
  }
  if (8 < (longlong)(pbVar42 + (1 - (longlong)pbVar6))) {
    iVar29 = 19999;
  }
  iVar28 = -iVar29;
  if ((char)uVar22 != '\0') {
    iVar28 = iVar29;
  }
  local_108 = pbVar20;
  if (uVar38 == 0) goto LAB_140050235;
LAB_140050104:
  local_ec[0] = 1;
  switch(param_3[3] & 3) {
  case 0:
    uVar32 = 1;
    break;
  case 1:
    uVar32 = 0;
    break;
  case 2:
    uVar32 = 2 - uVar32;
    break;
  case 3:
    uVar32 = uVar32 + 1;
  }
  if (uVar36 == 0) {
    uVar36 = uVar38;
  }
  uVar27 = 0x11;
  if ((int)uVar38 < 0x11) {
    uVar27 = uVar38;
  }
  local_130 = (double)uVar23;
  if (9 < (int)uVar38) {
    local_130 = local_130 * *(double *)(&DAT_140065fe8 + (ulonglong)uVar27 * 8) + (double)uVar21;
  }
  dVar2 = local_130;
  uVar21 = SUB84(local_130,0);
  uVar26 = iVar28 - uVar26;
  uVar22 = (ulonglong)local_130 >> 0x20;
  local_134 = uVar26;
  if (((int)uVar7 < 0x36) && ((int)uVar38 < 0x10)) {
    if (uVar26 == 0) {
      local_108 = pbVar14;
      uVar41 = FUN_140051430(&local_130,param_3,param_4,param_5,1,uVar32,local_ec);
      if ((int)uVar41 != 0) goto LAB_1400500e4;
    }
    else {
      if ((int)uVar26 < 1) {
        if (uVar26 < 0xffffffea) goto LAB_1400505fb;
        local_130 = local_130 / *(double *)(&DAT_140066030 + (ulonglong)-uVar26 * 8);
        uVar7 = 0;
      }
      else if (uVar26 < 0x17) {
        uVar7 = (uint)((ulonglong)local_130 >> 0x20) | 0x100000;
        if (uVar21 != 0) {
          uVar7 = uVar21;
        }
        iVar28 = 0;
        for (; (uVar7 & 1) == 0; uVar7 = uVar7 >> 1 | 0x80000000) {
          iVar28 = iVar28 + 1;
        }
        uVar7 = (uint)((int)((((uint)(uVar21 != 0) * 0x20 +
                              *(int *)(&DAT_140065e40 + (ulonglong)uVar26 * 4)) - iVar28) + 0x15) <
                      0x36);
        local_130 = local_130 * *(double *)(&DAT_140066030 + (ulonglong)uVar26 * 8);
      }
      else {
        if ((int)(0x25 - uVar38) < (int)uVar26) goto LAB_1400505fb;
        local_130 = local_130 * *(double *)(&DAT_140066030 + (ulonglong)(0xf - uVar38) * 8) *
                    *(double *)(&DAT_140066030 + (longlong)(int)(uVar26 - (0xf - uVar38)) * 8);
        uVar7 = 0;
      }
      dVar2 = local_130;
      local_108 = pbVar14;
      uVar41 = FUN_140051430(&local_130,param_3,param_4,param_5,uVar7,uVar32,local_ec);
      if ((int)uVar41 != 0) goto LAB_1400500e4;
      uVar22 = (ulonglong)dVar2 >> 0x20;
      puVar9 = local_140;
    }
    uVar26 = 0;
    pbVar14 = local_108;
  }
LAB_1400505fb:
  iVar28 = (int)pbVar14 - uVar27;
  uVar7 = iVar28 + uVar26;
  if (uVar7 == 0 || SCARRY4(iVar28,uVar26) != (int)uVar7 < 0) {
    iVar28 = 0;
    if ((int)uVar7 < 0) {
      uVar7 = -uVar7;
      if ((uVar7 & 0xf) != 0) {
        dVar2 = dVar2 / *(double *)(&DAT_140066030 + (ulonglong)(uVar7 & 0xf) * 8);
        uVar22 = (ulonglong)dVar2 >> 0x20;
        local_130 = dVar2;
      }
      uVar27 = (uint)uVar22;
      if (0xf < uVar7) {
        uVar26 = uVar7 >> 4;
        iVar28 = -0x3ff;
        if (0xff < uVar7) {
          iVar29 = 0;
          uVar7 = uVar26;
          do {
            iVar28 = iVar29 + ((uint)(uVar22 >> 0x14) & 0x7ff);
            iVar29 = iVar28 + -0x3ff;
            local_130 = (double)(CONCAT44((int)uVar22,local_130._0_4_) & 0x800fffffffffffff |
                                0x3ff0000000000000);
            local_130 = local_130 * 1e-256;
            uVar22 = (ulonglong)local_130 >> 0x20;
            uVar27 = (uint)((ulonglong)local_130 >> 0x20);
            uVar26 = uVar7 - 0x10;
            bVar43 = 0x1f < uVar7;
            uVar7 = uVar26;
          } while (bVar43);
          iVar28 = iVar28 + -0x7fe;
        }
        iVar28 = (uVar27 >> 0x14 & 0x7ff) + iVar28;
        local_130 = (double)(CONCAT44(uVar27,local_130._0_4_) & 0x800fffffffffffff |
                            0x3ff0000000000000);
        dVar2 = local_130;
        if (uVar26 != 0) {
          pdVar11 = (double *)&DAT_140066000;
          do {
            if ((uVar26 & 1) != 0) {
              local_130 = local_130 * *pdVar11;
            }
            uVar26 = uVar26 >> 1;
            pdVar11 = pdVar11 + 1;
            dVar2 = local_130;
          } while (uVar26 != 0);
        }
        goto LAB_1400507e1;
      }
    }
  }
  else {
    if ((uVar7 & 0xf) != 0) {
      dVar2 = dVar2 * *(double *)(&DAT_140066030 + (ulonglong)(uVar7 & 0xf) * 8);
      uVar22 = (ulonglong)dVar2 >> 0x20;
      local_130 = dVar2;
    }
    uVar27 = (uint)uVar22;
    iVar28 = 0;
    if (0xf < uVar7) {
      uVar26 = uVar7 >> 4;
      iVar28 = -0x3ff;
      if (0xff < uVar7) {
        iVar29 = 0;
        uVar7 = uVar26;
        do {
          iVar28 = iVar29 + ((uint)(uVar22 >> 0x14) & 0x7ff);
          iVar29 = iVar28 + -0x3ff;
          local_130 = (double)(CONCAT44((int)uVar22,local_130._0_4_) & 0x800fffffffffffff |
                              0x3ff0000000000000);
          local_130 = local_130 * 1e+256;
          uVar22 = (ulonglong)local_130 >> 0x20;
          uVar27 = (uint)((ulonglong)local_130 >> 0x20);
          uVar26 = uVar7 - 0x10;
          bVar43 = 0x1f < uVar7;
          uVar7 = uVar26;
        } while (bVar43);
        iVar28 = iVar28 + -0x7fe;
      }
      iVar28 = (uVar27 >> 0x14 & 0x7ff) + iVar28;
      local_130 = (double)(CONCAT44(uVar27,local_130._0_4_) & 0x800fffffffffffff |
                          0x3ff0000000000000);
      dVar2 = local_130;
      if (uVar26 != 0) {
        pdVar11 = (double *)&DAT_140065fd0;
        do {
          if ((uVar26 & 1) != 0) {
            local_130 = local_130 * *pdVar11;
          }
          uVar26 = uVar26 >> 1;
          pdVar11 = pdVar11 + 1;
          dVar2 = local_130;
        } while (uVar26 != 0);
      }
LAB_1400507e1:
      local_130 = dVar2;
    }
  }
  local_178 = uVar32;
  local_140 = puVar9;
  puVar9 = FUN_140052bb0(dVar2,(int *)&local_f4,(int *)&local_f0);
  local_f4 = iVar28 + local_f4;
  uVar7 = local_f0 - (int)local_100;
  local_110 = puVar9;
  if (uVar7 != 0 && (int)local_100 <= (int)local_f0) {
    FUN_140053e40((longlong)puVar9,uVar7);
    local_f4 = uVar7 + local_f4;
    local_f0 = (uint)local_100;
  }
  uVar41 = local_148;
  uVar7 = (uint)local_100;
  uVar32 = (local_f4 - uVar7) + local_f0;
  bVar43 = false;
  if ((int)(local_168[2] + 1) < (int)uVar32) {
    puVar35 = local_120;
    goto LAB_140051261;
  }
  uVar27 = local_168[1];
  local_170 = (ulonglong)uVar27;
  local_124 = uVar32;
  if ((int)uVar27 <= (int)uVar32) {
    local_108 = (byte *)((ulonglong)local_108 & 0xffffffff00000000);
    iVar28 = (int)local_140;
LAB_1400508a5:
    local_190 = (undefined8 *)FUN_140052dc0((longlong)pbVar15,uVar36,(int)pbVar14,uVar23,iVar28);
    local_198 = local_190 + 2;
    local_184 = -local_134;
    if ((int)local_134 < 0) {
      local_134 = 0;
    }
    else {
      local_184 = 0;
    }
    local_180 = uVar7 + 1;
    local_17c = local_178 & 1;
    iVar28 = 0;
LAB_140050972:
    puVar9 = local_190;
    puVar12 = FUN_140051ef0(*(int *)(local_190 + 1));
    FUN_140010230(puVar12 + 2,local_198,(longlong)*(int *)((longlong)puVar9 + 0x14) * 4 + 8);
    puVar9 = local_110;
    puVar13 = FUN_140051ef0(*(int *)(local_110 + 1));
    FUN_140010230(puVar13 + 2,puVar9 + 2,(longlong)*(int *)((longlong)puVar9 + 0x14) * 4 + 8);
    uVar32 = local_f0;
    uVar7 = local_f4;
    uVar27 = local_f0 - iVar28;
    iVar29 = local_f4 + iVar28;
    pbVar14 = (byte *)FUN_140052270(1);
    if (iVar29 < 0) {
      iVar24 = 0;
    }
    else {
      iVar24 = iVar29;
      iVar29 = 0;
    }
    iVar24 = iVar24 + local_184;
    iVar39 = (uVar32 - (uint)local_100) + uVar7;
    iVar40 = iVar39 - (uint)local_170;
    if ((int)(uint)local_170 <= iVar39) {
      iVar40 = 0;
    }
    iVar40 = iVar40 + (local_180 - uVar27);
    iVar39 = iVar24 + iVar40;
    iVar40 = iVar40 + (local_134 - iVar29);
    iVar29 = iVar40;
    if (iVar39 < iVar40) {
      iVar29 = iVar39;
    }
    if (iVar24 <= iVar29) {
      iVar29 = iVar24;
    }
    if (iVar29 < 1) {
      iVar29 = 0;
    }
    local_138 = uVar27;
    if (local_184 == 0) {
      local_160 = pbVar14;
    }
    else {
      local_160 = (byte *)FUN_1400524a0((undefined8 *)pbVar14,local_184);
      puVar9 = (undefined8 *)FUN_140052340((longlong)local_160,(longlong)puVar13);
      FUN_140052090(puVar13);
      puVar13 = puVar9;
    }
    uVar7 = iVar39 - (iVar28 + iVar29);
    if ((int)uVar7 < 1) {
      if ((int)uVar7 < 0) {
        FUN_140053e40((longlong)puVar13,-uVar7);
      }
    }
    else {
      puVar13 = FUN_1400526f0(puVar13,uVar7);
    }
    if (0 < (int)local_134) {
      puVar12 = FUN_1400524a0(puVar12,local_134);
    }
    if (0 < iVar40 - iVar29) {
      puVar12 = FUN_1400526f0(puVar12,iVar40 - iVar29);
    }
    pbVar14 = local_160;
    if (0 < iVar24 - iVar29) {
      pbVar14 = (byte *)FUN_1400526f0((undefined8 *)local_160,iVar24 - iVar29);
    }
    uVar7 = local_178;
    pbVar15 = (byte *)FUN_1400528f0((longlong)puVar13,(longlong)puVar12);
    local_160 = pbVar14;
    if (*(int *)(pbVar15 + 0x14) < 2) {
      if (*(int *)(pbVar15 + 0x18) == 0) goto LAB_1400511db;
    }
    uVar32 = *(uint *)(pbVar15 + 0x10);
    pbVar15[0x10] = 0;
    pbVar15[0x11] = 0;
    pbVar15[0x12] = 0;
    pbVar15[0x13] = 0;
    iVar28 = FUN_1400528a0((longlong)pbVar15,(longlong)pbVar14);
    puVar35 = local_120;
    uVar27 = (uint)local_100;
    local_158 = pbVar15;
    local_140 = puVar12;
    if ((uVar7 != 0) && (iVar28 < 1)) {
      uVar26 = uVar32 ^ local_17c;
      if (uVar26 == 0) {
        local_ec[0] = (uint)(local_17c == 0) * 0x10 + 0x11;
      }
      else {
        if (uVar32 != 0) {
          local_ec[0] = 0x21;
LAB_140050c56:
          bVar43 = true;
          iVar28 = 0;
          uVar23 = 0x20;
          dVar2 = 1.0;
          dVar3 = 1.0;
          goto LAB_140050c6b;
        }
        local_ec[0] = 0x11;
        if (local_124 == (uint)local_170) {
LAB_140050d99:
          iVar28 = 0;
          uVar23 = 0x10;
          if ((int)local_108 != 0) {
            dVar2 = 1.0;
            bVar43 = false;
            dVar3 = 1.0;
            if (1 < (int)local_138) goto LAB_140050c6b;
            goto LAB_140051027;
          }
          dVar2 = 1.0;
          bVar43 = false;
          dVar3 = 1.0;
          goto LAB_140050c6b;
        }
        lVar34 = 0;
        if ((int)uVar27 < 0x20) {
          uVar7 = uVar27;
        }
        else {
          uVar22 = local_100 & 0xffffffff;
          do {
            if (*(int *)((longlong)local_110 + lVar34 * 4 + 0x18) != 0) goto LAB_140050c4e;
            lVar34 = lVar34 + 1;
            iVar28 = (int)uVar22;
            uVar7 = iVar28 - 0x20;
            uVar22 = (ulonglong)uVar7;
          } while (0x3f < iVar28);
        }
        if (1 < (int)uVar7) {
          uVar21 = 0;
          uVar23 = *(uint *)((longlong)local_110 + lVar34 * 4 + 0x18);
          for (uVar36 = uVar23; (uVar36 & 1) == 0; uVar36 = uVar36 >> 1 | 0x80000000) {
            uVar21 = uVar21 + 1;
          }
          *(uint *)((longlong)local_110 + lVar34 * 4 + 0x18) = uVar23 >> ((byte)uVar21 & 0x1f);
          if (uVar21 < uVar7 - 1) goto LAB_140050c4e;
        }
        local_f4 = local_124 - 1;
        local_f0 = uVar27;
        local_110 = FUN_14004fb40(local_110,uVar27);
      }
      puVar35 = local_120;
      puVar12 = local_140;
      goto LAB_1400511df;
    }
    if (iVar28 < 0) {
      local_ec[0] = (uint)(uVar32 == 0) * 0x10 + 0x11;
      if ((uVar32 != 0) || (1 < (int)local_138)) goto LAB_1400511db;
      if ((int)local_108 != 0) goto LAB_1400511df;
      if (local_124 == (uint)local_170) goto LAB_1400511eb;
      pbVar15 = (byte *)FUN_1400526f0((undefined8 *)pbVar15,1);
      iVar28 = FUN_1400528a0((longlong)pbVar15,(longlong)pbVar14);
      uVar7 = 0x11;
      uVar27 = (uint)local_100;
      if (iVar28 < 1) goto LAB_1400511eb;
LAB_14005105d:
      if (local_124 == (uint)local_170) {
        local_ec[0] = 0x21;
        if (*(int *)((longlong)local_110 + 0x14) == 1) {
          if (*(int *)(local_110 + 3) == 1) {
            local_174 = 1;
          }
        }
      }
      else {
        local_f4 = local_f4 - uVar27;
        local_f0 = uVar27;
        local_ec[0] = uVar7;
        local_110 = FUN_14004fb40(local_110,uVar27);
      }
      goto LAB_1400511df;
    }
    if (iVar28 == 0) {
      if (uVar32 == 0) {
        local_ec[0] = 0x21;
        uVar7 = 1;
        if (local_138 == 1) goto LAB_14005105d;
        goto LAB_140051184;
      }
      local_ec[0] = 0x11;
      if ((int)local_108 == 0) goto LAB_140051184;
      puVar30 = (uint *)(local_110 + 3);
      goto LAB_140050fe4;
    }
    FUN_140052eb0((longlong)pbVar15,(longlong)pbVar14);
    uVar26 = 0;
    uVar27 = (uint)local_100;
    if ((double)CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da) <= 2.0) {
LAB_140050c4e:
      if (uVar32 == 0) goto LAB_140050d99;
      goto LAB_140050c56;
    }
    dVar2 = (double)CONCAT44(extraout_XMM0_Db,extraout_XMM0_Da) * 0.5;
    bVar43 = uVar32 != 0;
    uVar23 = (uint)(uVar32 == 0) * 0x10 + 0x10;
    uVar26 = 0;
    if (2147483647.0 <= dVar2) {
      iVar28 = 0;
      dVar3 = dVar2;
    }
    else {
      iVar28 = (int)dVar2;
      dVar3 = (double)(int)dVar2;
      dVar2 = dVar2 - dVar3;
      if (uVar7 == 2) {
        if (uVar32 != 0) {
LAB_140050eb7:
          if (0.0 < dVar2) goto LAB_140050ece;
        }
      }
      else if (uVar7 == 1) {
        if (uVar32 == 0) goto LAB_140050eb7;
      }
      else if (0.5 <= dVar2) {
LAB_140050ece:
        iVar28 = iVar28 + 1;
        uVar23 = 0x30 - uVar23;
        dVar3 = (double)iVar28;
      }
    }
LAB_140050c6b:
    iVar29 = local_f4 + local_f0;
    uVar7 = uVar27 - local_f0;
    if ((uVar7 != 0 && (int)local_f0 <= (int)uVar27) && (int)local_108 == 0) {
      local_110 = FUN_1400526f0(local_110,uVar7);
      local_f4 = local_f4 - uVar7;
      local_f0 = (uint)local_100;
    }
    puVar9 = FUN_140052bb0(dVar3,(int *)&local_188,&local_19c);
    local_138 = uVar23;
    if ((int)local_188 < 0) {
      FUN_140053e40((longlong)puVar9,-local_188);
    }
    else if (local_188 != 0) {
      puVar9 = FUN_1400526f0(puVar9,local_188);
    }
    puVar12 = local_110;
    if (bVar43) {
      puVar16 = (undefined8 *)FUN_140054000((longlong)local_110,(longlong)puVar9);
      iVar24 = *(int *)((longlong)puVar16 + 0x14);
      local_110 = puVar16;
      if (iVar24 <= *(int *)((longlong)puVar12 + 0x14)) {
        puVar35 = (uint *)((longlong)puVar16 + (longlong)iVar24 * 4 + 0x14);
        uVar7 = 0x1f;
        if (*puVar35 != 0) {
          for (; *puVar35 >> uVar7 == 0; uVar7 = uVar7 - 1) {
          }
        }
        puVar35 = (uint *)((longlong)puVar12 + (longlong)iVar24 * 4 + 0x14);
        uVar32 = 0x1f;
        if (*puVar35 != 0) {
          for (; *puVar35 >> uVar32 == 0; uVar32 = uVar32 - 1) {
          }
        }
        if ((uVar32 ^ 0x1f) <= (uVar7 ^ 0x1f)) goto LAB_140050e25;
      }
      if ((int)local_108 == 0) {
        FUN_140053e40((longlong)puVar16,1);
        local_f4 = local_f4 + 1;
        local_124 = local_124 + 1;
LAB_140050e23:
        local_108 = (byte *)((ulonglong)local_108 & 0xffffffff00000000);
        iVar28 = 0;
      }
      else {
        local_f0 = local_f0 + 1;
        local_108 = (byte *)CONCAT44(local_108._4_4_,(uint)(local_f0 != (uint)local_100));
      }
    }
    else {
      puVar16 = FUN_1400528f0((longlong)local_110,(longlong)puVar9);
      uVar7 = local_124;
      bVar43 = (int)local_108 == 0;
      local_108 = (byte *)CONCAT44(local_108._4_4_,1);
      local_110 = puVar16;
      if (bVar43) {
        iVar24 = *(int *)((longlong)puVar12 + 0x14);
        if (iVar24 <= *(int *)((longlong)puVar16 + 0x14)) {
          puVar35 = (uint *)((longlong)puVar16 + (longlong)iVar24 * 4 + 0x14);
          uVar32 = 0x1f;
          if (*puVar35 != 0) {
            for (; *puVar35 >> uVar32 == 0; uVar32 = uVar32 - 1) {
            }
          }
          puVar35 = (uint *)((longlong)puVar12 + (longlong)iVar24 * 4 + 0x14);
          uVar27 = 0x1f;
          if (*puVar35 != 0) {
            for (; *puVar35 >> uVar27 == 0; uVar27 = uVar27 - 1) {
            }
          }
          if ((uVar32 ^ 0x1f) <= (uVar27 ^ 0x1f)) {
            local_108 = (byte *)((ulonglong)local_108._4_4_ << 0x20);
            goto LAB_140050e25;
          }
        }
        if (local_124 != (uint)local_170) {
          puVar16 = FUN_1400526f0(puVar16,1);
          local_f4 = local_f4 - 1;
          local_124 = uVar7 - 1;
          uVar26 = 0;
          local_110 = puVar16;
          goto LAB_140050e23;
        }
        local_f0 = local_f0 - 1;
        local_124 = (uint)local_170;
      }
    }
LAB_140050e25:
    FUN_140052090(puVar9);
    FUN_140052090(puVar12);
    puVar9 = local_140;
    puVar35 = local_120;
    pbVar15 = local_158;
    puVar12 = local_140;
    if (uVar26 != 0) {
      goto LAB_1400511df;
    }
    if ((iVar29 == local_f0 + local_f4) && (iVar28 != 0)) {
      dVar3 = dVar3 * 5e-16;
      if (dVar2 + -0.5 < -dVar3) {
        if (dVar3 < dVar2) goto LAB_140050ffc;
      }
      else if ((dVar3 < dVar2 + -0.5) && (dVar2 < 1.0 - dVar3)) goto LAB_140050ffc;
    }
    iVar28 = 0;
    if ((int)local_108 == 0) {
      iVar28 = FUN_140053fb0((longlong)puVar16);
    }
    FUN_140052090(puVar13);
    FUN_140052090(puVar9);
    FUN_140052090((undefined8 *)local_160);
    FUN_140052090((undefined8 *)local_158);
    goto LAB_140050972;
  }
  uVar32 = local_f4 - uVar27;
  if (uVar32 != 0 && (int)uVar27 <= (int)local_f4) {
    puVar9 = FUN_1400526f0(puVar9,uVar32);
    uVar27 = (uint)local_170;
    local_f0 = local_f0 + uVar32;
    local_110 = puVar9;
LAB_1400510d4:
    local_108 = (byte *)CONCAT44(local_108._4_4_,1);
    iVar28 = (int)local_140;
    uVar7 = (uint)local_100;
    local_f4 = uVar27;
    if (local_174 == 0) {
      local_124 = uVar27;
    }
    else {
      iVar29 = local_124 + 1;
      local_124 = uVar27;
      if (iVar29 < (int)uVar27) goto LAB_1400510fd;
    }
    goto LAB_1400508a5;
  }
  if (-1 < (int)uVar32) goto LAB_1400510d4;
  bVar43 = SCARRY4(local_f0,uVar32);
  local_f0 = local_f0 + uVar32;
  if (local_f0 != 0 && bVar43 == (int)local_f0 < 0) {
    FUN_140053e40((longlong)puVar9,-uVar32);
    uVar27 = (uint)local_170;
    goto LAB_1400510d4;
  }
  if (-2 < (int)local_f0) {
    local_f0 = 1;
    *(undefined8 *)((longlong)puVar9 + 0x14) = 0x100000001;
    goto LAB_1400510d4;
  }
LAB_1400510fd:
  *(undefined8 *)((longlong)puVar9 + 0x14) = 0;
  *local_120 = uVar27;
  local_ec[0] = 0x50;
  param_2 = local_150;
  uVar32 = local_ec[0];
  goto joined_r0x000140051368;
LAB_140050ffc:
  local_ec[0] = local_ec[0] | local_138;
LAB_1400511df:
  bVar43 = true;
  if ((int)local_108 == 0) goto LAB_1400511eb;
  goto LAB_140051218;
  while (uVar7 = *puVar30, puVar30 = puVar30 + 1, uVar7 == 0xffffffff) {
LAB_140050fe4:
    if ((uint *)((longlong)local_110 + (longlong)((int)local_f0 >> 5) * 4 + 0x18) <= puVar30) {
      if (((local_f0 & 0x1f) == 0) || ((-1 << (sbyte)(local_f0 & 0x1f) | *puVar30) == 0xffffffff)) {
        *(undefined8 *)((longlong)local_110 + 0x14) = 0x100000001;
        local_f0 = 1;
        local_f4 = ((uint)local_170 + uVar27) - 1;
        local_ec[0] = 0x21;
        goto LAB_1400511eb;
      }
      break;
    }
  }
LAB_140051184:
  if (((int)uVar27 <= (int)local_138) || ((int)local_108 != 0)) {
    if ((*(byte *)(local_110 + 3) & 1) != 0) {
      if (uVar32 == 0) {
        if (local_138 == 1) {
LAB_140051027:
          *(undefined4 *)((longlong)local_110 + 0x14) = 0;
          local_f4 = (uint)local_170;
          local_ec[0] = 0x50;
          pbVar15 = local_158;
          puVar35 = local_120;
          puVar12 = local_140;
        }
        else {
          piVar19 = (int *)(local_110 + 3);
          piVar17 = piVar19 + *(int *)((longlong)local_110 + 0x14);
          do {
            if (*piVar19 != 0) {
              *piVar19 = *piVar19 + -1;
              local_ec[0] = 0x11;
              goto LAB_1400511df;
            }
            *piVar19 = -1;
            piVar19 = piVar19 + 1;
          } while (piVar19 < piVar17);
          local_ec[0] = 0x11;
        }
        goto LAB_1400511df;
      }
      local_110 = (undefined8 *)FUN_14004fa50(local_110);
      puVar35 = (uint *)((longlong)local_110 +
                        (longlong)*(int *)((longlong)local_110 + 0x14) * 4 + 0x14);
      uVar7 = 0x1f;
      if (*puVar35 != 0) {
        for (; *puVar35 >> uVar7 == 0; uVar7 = uVar7 - 1) {
        }
      }
      if ((uVar7 ^ 0x1f) != (-local_f0 & 0x1f)) {
        local_f0 = local_f0 + 1;
      }
      local_ec[0] = 0x21;
    }
LAB_1400511db:
    puVar35 = local_120;
    goto LAB_1400511df;
  }
LAB_1400511eb:
  bVar43 = false;
  uVar7 = (int)local_100 - local_f0;
  if (uVar7 != 0) {
    if ((int)uVar7 < 1) {
      FUN_140053e40((longlong)local_110,-uVar7);
    }
    else {
      local_110 = FUN_1400526f0(local_110,uVar7);
    }
    local_f4 = local_f4 - uVar7;
  }
LAB_140051218:
  *puVar35 = local_f4;
  FUN_140052090(puVar13);
  FUN_140052090(puVar12);
  FUN_140052090((undefined8 *)local_160);
  FUN_140052090(local_190);
  FUN_140052090((undefined8 *)pbVar15);
  if ((int)local_168[2] < (int)local_f4) {
    puVar9 = local_110;
LAB_140051261:
    param_2 = local_150;
    FUN_140052090(puVar9);
    local_110 = (undefined8 *)0x0;
    piVar17 = _errno();
    *piVar17 = 0x22;
    switch(local_168[3] & 3) {
    case 1:
switchD_140051294_caseD_1:
      local_ec[0] = 0xa3;
      FUN_14000f280(param_5,0,
                    (longlong)(int)((((int)local_100 >> 5) + 1) - (uint)((local_100 & 0x1f) == 0))
                    << 2);
LAB_140051349:
      *puVar35 = local_168[2] + 1;
      goto LAB_140051353;
    case 2:
      if ((int)local_148 == 0) goto switchD_140051294_caseD_1;
      break;
    case 3:
      if ((int)local_148 != 0) goto switchD_140051294_caseD_1;
    }
    local_ec[0] = 0x11;
    *puVar35 = local_168[2];
    uVar7 = *local_168;
    iVar28 = (int)(uVar7 + 0x1f) >> 5;
    lVar34 = (longlong)iVar28 * 4;
    if (0 < iVar28) {
      puVar18 = *param_5 + 4;
      if (*param_5 + 4 < *param_5 + lVar34) {
        puVar18 = *param_5 + lVar34;
      }
      FUN_14000f280(param_5,(uint)CONCAT71((int7)((ulonglong)local_168 >> 8),0xff),
                    ((ulonglong)(puVar18 + ~(ulonglong)param_5) & 0xfffffffffffffffc) + 4);
    }
    uVar7 = uVar7 & 0x1f;
    if (uVar7 != 0) {
      *(uint *)(param_5[-1] + lVar34 + 0xc) =
           *(uint *)(param_5[-1] + lVar34 + 0xc) >> (0x20U - (char)uVar7 & 0x1f);
    }
  }
  param_2 = local_150;
LAB_140051353:
  uVar7 = (uint)local_100;
  uVar41 = local_148;
  uVar32 = local_ec[0];
  if (bVar43) {
joined_r0x000140051368:
    if (local_174 == 0) {
      local_ec[0] = (uVar32 & 0xfffffff8) + (uint)(0 < *(int *)((longlong)local_110 + 0x14)) * 2;
      if ((uVar32 & 0x30) == 0) goto LAB_14004fd05;
      local_ec[0] = local_ec[0] | 0x40;
    }
    else {
      *(undefined4 *)((longlong)local_110 + 0x14) = 0;
      local_ec[0] = 0x50;
    }
    piVar17 = _errno();
    uVar7 = (uint)local_100;
    *piVar17 = 0x22;
  }
LAB_14004fd05:
  if (param_2 != (longlong *)0x0) {
    *param_2 = (longlong)local_118;
  }
  if ((int)uVar41 != 0) {
    local_ec[0] = local_ec[0] | 8;
  }
  if (local_110 != (undefined8 *)0x0) {
    FUN_140052f90(param_5,uVar7,(longlong)local_110);
    FUN_140052090(local_110);
  }
  return local_ec[0];
}

