
bool isDate(long *param_1,uint param_2,long *param_3,ulong *param_4)

{
  c_char *pcVar1;
  c_char cVar2;
  byte bVar3;
  char cVar4;
  bool bVar5;
  int iVar6;
  double *pdVar7;
  usize uVar8;
  int *piVar9;
  long lVar10;
  long lVar11;
  ushort uVar12;
  long lVar13;
  char *pcVar14;
  byte *pbVar15;
  int iVar16;
  int iVar17;
  ulong uVar18;
  char cVar19;
  int iVar20;
  uint uVar21;
  ulong uVar22;
  c_char *s;
  ulong *puVar23;
  byte *pbVar24;
  byte *pbVar25;
  uint uVar26;
  ulong uVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  undefined4 local_f4;
  double local_f0;
  undefined8 uStack_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  double local_d0;
  undefined8 local_c8;
  double local_b8;
  int local_ac [3];
  
  param_4[3] = 0;
  param_4[2] = 0;
  param_4[5] = 0;
  param_4[4] = 0;
  param_4[1] = 0;
  *param_4 = 0;
  if (param_2 == 0) {
    iVar6 = sqlite3NotPureFunc(param_1);
    if (iVar6 == 0) {
      return true;
    }
    puVar23 = (ulong *)(param_1[3] + 0x50);
    uVar27 = *puVar23;
    if (uVar27 == 0) {
      piVar9 = (int *)**(undefined8 **)(*param_1 + 0x28);
      if ((*piVar9 < 2) || (*(code **)(piVar9 + 0x22) == (code *)0x0)) {
        iVar6 = (**(code **)(piVar9 + 0x1e))(piVar9,&local_f0);
        *puVar23 = (long)(local_f0 * 86400000.0);
      }
      else {
        iVar6 = (**(code **)(piVar9 + 0x22))(piVar9,puVar23);
      }
      if (iVar6 != 0) {
        *puVar23 = 0;
        *param_4 = 0;
        return true;
      }
      uVar27 = *puVar23;
    }
    *param_4 = uVar27;
    if ((long)uVar27 < 1) {
      return true;
    }
    *(undefined1 *)(param_4 + 5) = 1;
    return false;
  }
  pdVar7 = (double *)*param_3;
  uVar12 = *(ushort *)(pdVar7 + 1);
  if ((byte)sqlite3_value_type_aType[(ulong)uVar12 & 0x3f] - 1 < 2) {
    if ((uVar12 >> 3 & 1) == 0) {
      if ((uVar12 & 0x24) == 0) {
        if ((uVar12 & 0x12) == 0) {
          dVar28 = 0.0;
        }
        else {
          dVar28 = (double)memRealValue();
        }
      }
      else {
        dVar28 = (double)(long)*pdVar7;
      }
    }
    else {
      dVar28 = *pdVar7;
    }
    param_4[4] = (ulong)dVar28;
    *(undefined1 *)((long)param_4 + 0x29) = 1;
    if ((0.0 <= dVar28) && (dVar28 < 5373484.5)) {
      *(undefined1 *)(param_4 + 5) = 1;
      *param_4 = (long)(dVar28 * 86400000.0 + 0.5);
    }
    goto joined_r0x010f2ec4;
  }
  if ((((uVar12 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)pdVar7 + 10) == '\x01')) {
    s = (c_char *)pdVar7[2];
  }
  else {
    if ((uVar12 & 1) != 0) {
      return true;
    }
    s = (c_char *)valueToText(pdVar7,1);
  }
  if (s == (c_char *)0x0) {
    return true;
  }
  cVar2 = *s;
  pcVar1 = s;
  if (cVar2 == 0x2d) {
    pcVar1 = s + 1;
  }
  iVar6 = getDigits(pcVar1,"40f-21a-21d",&local_f0,local_ac,&local_f4);
  if (iVar6 == 3) {
    pbVar24 = s + (ulong)(cVar2 == 0x2d) + 9;
    do {
      do {
        pbVar24 = pbVar24 + 1;
      } while ((ulong)*pbVar24 == 0x54);
    } while ((sqlite3CtypeMap[*pbVar24] & 1) != 0);
    iVar6 = parseHhMmSs(pbVar24,param_4);
    if (iVar6 != 0) {
      if (*pbVar24 != 0) goto LAB_010f1f44;
      *(undefined1 *)((long)param_4 + 0x2b) = 0;
    }
    *(undefined1 *)((long)param_4 + 0x2a) = 1;
    iVar6 = -local_f0._0_4_;
    if (cVar2 != 0x2d) {
      iVar6 = local_f0._0_4_;
    }
    *(undefined1 *)(param_4 + 5) = 0;
    *(int *)(param_4 + 1) = iVar6;
    *(int *)((long)param_4 + 0xc) = local_ac[0];
    *(undefined4 *)(param_4 + 2) = local_f4;
    if (*(char *)((long)param_4 + 0x2c) != '\0') {
      computeJD(param_4);
    }
  }
  else {
LAB_010f1f44:
    iVar6 = parseHhMmSs(s,param_4);
    if (iVar6 != 0) {
      lVar10 = 0;
      do {
        bVar3 = s[lVar10];
        if (bVar3 == (&DAT_010010f3)[lVar10]) {
          if (bVar3 == 0) goto code_r0x010f1f98;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[(byte)(&DAT_010010f3)[lVar10]])
        goto LAB_010f2dfc;
        lVar10 = lVar10 + 1;
      } while( true );
    }
  }
joined_r0x010f2ec4:
  if ((int)param_2 < 2) {
LAB_010f2ec8:
    computeJD(param_4);
    if (*(char *)((long)param_4 + 0x2e) == '\0') {
      return 0x1a6401072fdff < *param_4;
    }
    return true;
  }
  uVar27 = 1;
LAB_010f20cc:
  lVar10 = param_3[uVar27];
  if ((((*(ushort *)(lVar10 + 8) ^ 0xffff) & 0x202) == 0) && (*(char *)(lVar10 + 10) == '\x01')) {
    pbVar24 = *(byte **)(lVar10 + 0x10);
    uVar12 = *(ushort *)(lVar10 + 8);
joined_r0x010f22dc:
    if ((uVar12 >> 1 & 1) == 0) goto joined_r0x010f2130;
LAB_010f211c:
    if (*(char *)(lVar10 + 10) != '\x01') goto joined_r0x010f2130;
  }
  else {
    if ((*(ushort *)(lVar10 + 8) & 1) != 0) {
      pbVar24 = (byte *)0x0;
      uVar12 = *(ushort *)(lVar10 + 8);
      goto joined_r0x010f22dc;
    }
    pbVar24 = (byte *)valueToText(lVar10,1);
    lVar10 = param_3[uVar27];
    uVar12 = *(ushort *)(lVar10 + 8);
    if ((uVar12 >> 1 & 1) != 0) goto LAB_010f211c;
joined_r0x010f2130:
    if ((uVar12 & 0x11) == 0) {
      valueBytes(lVar10,1);
    }
  }
  if (pbVar24 == (byte *)0x0) {
    return true;
  }
  local_ac[0] = 1;
  uVar22 = (ulong)*pbVar24;
  bVar3 = sqlite3UpperToLower[uVar22];
  uVar26 = (uint)bVar3;
  uVar21 = (uint)*pbVar24;
  if (bVar3 < 0x6c) {
    if (((9 < uVar26 - 0x30) && (uVar26 != 0x2b)) && (uVar26 != 0x2d)) goto LAB_010f28c0;
    lVar10 = 1;
    uVar26 = (uint)pbVar24[1];
    pbVar25 = pbVar24;
    if (pbVar24[1] != 0) {
      do {
        if ((uVar26 == 0x3a) || ((sqlite3CtypeMap[uVar26] & 1) != 0)) break;
        lVar10 = lVar10 + 1;
        pbVar25 = pbVar25 + 1;
        uVar26 = (uint)pbVar24[lVar10];
      } while (uVar26 != 0);
    }
    iVar6 = sqlite3AtoF(pbVar24,&local_b8,lVar10,1);
    if (iVar6 < 1) {
      return true;
    }
    if (uVar26 == 0x3a) {
      pbVar25 = pbVar24;
      if (uVar21 - 0x3a < 0xfffffff6) {
        pbVar25 = pbVar24 + 1;
      }
      uStack_d8 = 0;
      local_e0 = 0;
      local_c8 = 0;
      local_d0 = 0.0;
      uStack_e8 = 0;
      local_f0 = 0.0;
      iVar6 = parseHhMmSs(pbVar25,&local_f0);
      if (iVar6 != 0) goto LAB_010f28c0;
      if ((char)local_c8 == '\0') {
        if (local_c8._2_1_ == '\0') {
          iVar6 = 2000;
          iVar16 = 1;
          iVar20 = 1;
joined_r0x010f2794:
          if (local_c8._1_1_ == '\0') {
            iVar17 = iVar16 + 0xc;
            if (2 < iVar16) {
              iVar17 = iVar16;
            }
            iVar6 = iVar6 - (uint)(iVar16 < 3);
            dVar28 = (double)(long)(((double)(int)(((iVar6 * -0x147b >> 0x13) -
                                                   (iVar6 * -0x147b >> 0x1f)) +
                                                   ((iVar6 * 0x147b >> 0x15) -
                                                   (iVar6 * 0x147b >> 0x1f)) +
                                                   (iVar17 * 0x4ab51 + 0x4ab51) / 10000 + iVar20 +
                                                   (iVar6 * 0x8ead + 0xa445afcU) / 100 + 2) +
                                    -1524.5) * 86400000.0);
            if (local_c8._3_1_ != '\0') {
              dVar28 = (double)((long)(local_d0 * 1000.0) +
                                (long)local_e0._4_4_ * 3600000 + (long)(int)uStack_d8 * 60000 +
                               (long)dVar28);
              if (local_c8._4_1_ != '\0') {
                dVar28 = (double)((long)dVar28 + (long)uStack_d8._4_4_ * -60000);
              }
            }
            goto LAB_010f279c;
          }
        }
        else if (0xffffc686 < (int)uStack_e8 - 10000U) {
          iVar6 = (int)uStack_e8;
          iVar16 = uStack_e8._4_4_;
          iVar20 = (int)local_e0;
          goto joined_r0x010f2794;
        }
        dVar28 = 0.0;
      }
      else {
        dVar28 = local_f0;
      }
LAB_010f279c:
      lVar11 = ((long)dVar28 + -43200000) % 86400000;
      lVar10 = -lVar11;
      if (*pbVar24 != 0x2d) {
        lVar10 = lVar11;
      }
      computeJD(param_4);
      *(undefined2 *)((long)param_4 + 0x2a) = 0;
      *(undefined1 *)((long)param_4 + 0x2c) = 0;
      local_ac[0] = 0;
      *param_4 = *param_4 + lVar10;
      goto LAB_010f28c0;
    }
    do {
      pbVar25 = pbVar25 + 1;
    } while ((sqlite3CtypeMap[*pbVar25] & 1) != 0);
    uVar8 = strlen(pbVar25);
    uVar26 = (uint)uVar8 & 0x3fffffff;
    if (uVar26 - 0xb < 0xfffffff8) goto LAB_010f28c0;
    uVar26 = uVar26 - ((pbVar25[(uVar8 & 0x3fffffff) - 1] & 0xdf) == 0x53);
    computeJD(param_4);
    dVar28 = local_b8;
    lVar10 = 0;
    local_ac[0] = 1;
    dVar30 = -0.5;
    if (0.0 <= local_b8) {
      dVar30 = 0.5;
    }
    do {
      lVar11 = lVar10 * 0x20;
      if (uVar26 == (byte)(&DAT_01107c69)[lVar11]) {
        lVar13 = 0;
        uVar21 = uVar26 + 1;
        do {
          if ((ulong)(byte)(&PTR_s_second_01107c70)[lVar10 * 4][lVar13] == 0) {
            cVar19 = '\0';
            cVar4 = sqlite3UpperToLower[pbVar25[lVar13]];
LAB_010f22c8:
            if (cVar19 != cVar4) goto LAB_010f2264;
            break;
          }
          cVar19 = sqlite3UpperToLower[(byte)(&PTR_s_second_01107c70)[lVar10 * 4][lVar13]];
          cVar4 = sqlite3UpperToLower[pbVar25[lVar13]];
          if (cVar19 != cVar4) goto LAB_010f22c8;
          uVar21 = uVar21 - 1;
          lVar13 = lVar13 + 1;
        } while (1 < uVar21);
        dVar29 = *(double *)(&DAT_01107c78 + lVar11);
        bVar5 = false;
        if ((-dVar29 < local_b8) && (bVar5 = false, !NAN(local_b8) && !NAN(dVar29))) {
          bVar5 = local_b8 < dVar29;
        }
        if (bVar5) {
          if ((&aXformType)[lVar11] == '\x02') {
            iVar6 = (int)local_b8;
            computeYMD_HMS(param_4);
            *(int *)(param_4 + 1) = (int)param_4[1] + iVar6;
LAB_010f2888:
            *(undefined1 *)(param_4 + 5) = 0;
            dVar28 = dVar28 - (double)(int)dVar28;
          }
          else if ((&aXformType)[lVar11] == '\x01') {
            computeYMD_HMS(param_4);
            iVar6 = *(int *)((long)param_4 + 0xc) + (int)dVar28;
            if (iVar6 < 1) {
              uVar26 = -((0xcU - iVar6) / 0xc);
            }
            else {
              uVar26 = (iVar6 - 1U) / 0xc;
            }
            *(uint *)(param_4 + 1) = (int)param_4[1] + uVar26;
            *(uint *)((long)param_4 + 0xc) = iVar6 + uVar26 * -0xc;
            goto LAB_010f2888;
          }
          computeJD(param_4);
          local_ac[0] = 0;
          *param_4 = *param_4 + (long)(dVar30 + *(double *)(&UNK_01107c80 + lVar11) * dVar28);
          break;
        }
      }
LAB_010f2264:
      lVar10 = lVar10 + 1;
    } while (lVar10 != 6);
    *(undefined2 *)((long)param_4 + 0x2a) = 0;
    goto LAB_010f28bc;
  }
  if (bVar3 < 0x75) {
    if (uVar26 == 0x6c) {
      pcVar14 = "localtime";
      do {
        pbVar24 = pbVar24 + 1;
        if ((uint)uVar22 == (uint)(byte)*pcVar14) {
          if ((uint)uVar22 == 0) goto code_r0x010f24b8;
        }
        else if (sqlite3UpperToLower[uVar22] != sqlite3UpperToLower[(byte)*pcVar14])
        goto LAB_010f28c0;
        uVar22 = (ulong)*pbVar24;
        pcVar14 = pcVar14 + 1;
      } while( true );
    }
    if (uVar26 != 0x73) goto LAB_010f28c0;
    if (uVar21 == 0) {
      cVar19 = '\0';
      pcVar14 = "start of ";
LAB_010f2b40:
      if (cVar19 != sqlite3UpperToLower[(byte)*pcVar14]) goto LAB_010f28c0;
    }
    else {
      bVar3 = pbVar24[1];
      if (bVar3 == 0) {
        pcVar14 = "tart of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x54) {
        pcVar14 = "tart of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[2];
      if (bVar3 == 0) {
        pcVar14 = "art of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x41) {
        pcVar14 = "art of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[3];
      if (bVar3 == 0) {
        pcVar14 = "rt of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x52) {
        pcVar14 = "rt of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[4];
      if (bVar3 == 0) {
        pcVar14 = "t of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x54) {
        pcVar14 = "t of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[5];
      if (bVar3 == 0) {
        pcVar14 = " of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if (bVar3 != 0x20) {
        pcVar14 = " of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[6];
      if (bVar3 == 0) {
        pcVar14 = "of ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x4f) {
        pcVar14 = "of ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[7];
      if (bVar3 == 0) {
        pcVar14 = "f ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if ((bVar3 & 0xdf) != 0x46) {
        pcVar14 = "f ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
      bVar3 = pbVar24[8];
      if (bVar3 == 0) {
        pcVar14 = " ";
        cVar19 = '\0';
        goto LAB_010f2b40;
      }
      if (bVar3 != 0x20) {
        pcVar14 = " ";
        cVar19 = sqlite3UpperToLower[bVar3];
        goto LAB_010f2b40;
      }
    }
    if ((char)param_4[5] == '\0') {
      if (*(char *)((long)param_4 + 0x2a) != '\0') goto LAB_010f2c98;
      if (*(char *)((long)param_4 + 0x2b) == '\0') goto LAB_010f28c0;
      iVar6 = 1;
      lVar10 = 0x10;
      param_4[1] = 0x1000007d0;
    }
    else {
      if (*(char *)((long)param_4 + 0x2a) != '\0') goto LAB_010f2c98;
      if (0x1a6401072fdff < *param_4) {
        param_4[3] = 0;
        param_4[2] = 0;
        param_4[5] = 0;
        param_4[4] = 0;
        param_4[1] = 0;
        *param_4 = 0;
        *(undefined1 *)((long)param_4 + 0x2e) = 1;
        goto LAB_010f2c98;
      }
      uVar22 = (*param_4 + 43200000) / 86400000;
      iVar16 = (int)(((double)uVar22 + -1867216.25) / 36524.25);
      iVar6 = iVar16 + 3;
      if (-1 < iVar16) {
        iVar6 = iVar16;
      }
      iVar16 = (((int)uVar22 + iVar16) - (iVar6 >> 2)) + 0x5f5;
      uVar26 = (uint)(((double)iVar16 + -122.1) / 365.25);
      iVar16 = iVar16 - ((uVar26 & 0x7fff) * 0x8ead) / 100;
      iVar17 = (int)((double)iVar16 / 30.6001);
      iVar20 = -0xd;
      if (iVar17 < 0xe) {
        iVar20 = -1;
      }
      iVar6 = -0x126c;
      if (iVar20 + iVar17 < 3) {
        iVar6 = -0x126b;
      }
      *(int *)((long)param_4 + 0xc) = iVar20 + iVar17;
      *(int *)(param_4 + 2) = iVar16 - (int)((double)iVar17 * 30.6001);
      iVar6 = iVar6 + uVar26;
      lVar10 = 8;
    }
    *(int *)((long)param_4 + lVar10) = iVar6;
    *(undefined1 *)((long)param_4 + 0x2a) = 1;
LAB_010f2c98:
    pbVar24 = pbVar24 + 9;
    pcVar14 = "month";
    *(undefined2 *)((long)param_4 + 0x2b) = 1;
    *(undefined4 *)((long)param_4 + 0x14) = 0;
    *(undefined4 *)(param_4 + 3) = 0;
    param_4[4] = 0;
    *(undefined2 *)(param_4 + 5) = 0;
    pbVar25 = pbVar24;
    do {
      uVar26 = (uint)*pbVar25;
      if (uVar26 == (byte)*pcVar14) {
        if (uVar26 == 0) {
          *(undefined4 *)(param_4 + 2) = 1;
          goto LAB_010f28c8;
        }
      }
      else if (sqlite3UpperToLower[uVar26] != sqlite3UpperToLower[(uint)(byte)*pcVar14])
      goto code_r0x010f2ce4;
      pbVar25 = pbVar25 + 1;
      pcVar14 = pcVar14 + 1;
    } while( true );
  }
  if (uVar26 == 0x75) {
    pcVar14 = "unixepoch";
    pbVar25 = pbVar24 + 1;
    uVar18 = uVar22;
    do {
      if ((uint)uVar18 == (uint)(byte)*pcVar14) {
        if ((uint)uVar18 == 0) goto code_r0x010f2530;
      }
      else if (sqlite3UpperToLower[uVar18] != sqlite3UpperToLower[(byte)*pcVar14])
      goto LAB_010f26bc;
      uVar18 = (ulong)*pbVar25;
      pcVar14 = pcVar14 + 1;
      pbVar25 = pbVar25 + 1;
    } while( true );
  }
  if (uVar26 != 0x77) goto LAB_010f28c0;
  if (uVar21 == 0) {
    cVar19 = '\0';
    pbVar25 = &DAT_01005de1;
LAB_010f2a30:
    if (cVar19 != sqlite3UpperToLower[*pbVar25]) goto LAB_010f28c0;
  }
  else {
    bVar3 = pbVar24[1];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de2;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x45) {
      pbVar25 = &DAT_01005de2;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[2];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de3;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x45) {
      pbVar25 = &DAT_01005de3;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[3];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de4;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x4b) {
      pbVar25 = &DAT_01005de4;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[4];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de5;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x44) {
      pbVar25 = &DAT_01005de5;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[5];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de6;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x41) {
      pbVar25 = &DAT_01005de6;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[6];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de7;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if ((bVar3 & 0xdf) != 0x59) {
      pbVar25 = &DAT_01005de7;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
    bVar3 = pbVar24[7];
    if (bVar3 == 0) {
      pbVar25 = &DAT_01005de8;
      cVar19 = '\0';
      goto LAB_010f2a30;
    }
    if (bVar3 != 0x20) {
      pbVar25 = &DAT_01005de8;
      cVar19 = sqlite3UpperToLower[bVar3];
      goto LAB_010f2a30;
    }
  }
  uVar8 = strlen(pbVar24 + 8);
  iVar6 = sqlite3AtoF(pbVar24 + 8,&local_b8,(uint)uVar8 & 0x3fffffff,1);
  if ((iVar6 < 1) || (7.0 <= local_b8)) goto LAB_010f28c0;
  uVar26 = (uint)local_b8;
  if (((int)uVar26 < 0) || (local_b8 != (double)(int)uVar26)) goto LAB_010f28c0;
  computeYMD_HMS(param_4);
  *(undefined1 *)((long)param_4 + 0x2c) = 0;
  *(undefined1 *)(param_4 + 5) = 0;
  computeJD(param_4);
  *(undefined2 *)((long)param_4 + 0x2a) = 0;
  *(undefined1 *)((long)param_4 + 0x2c) = 0;
  lVar10 = ((long)(*param_4 + 0x7b98a00) / 86400000) % 7;
  lVar11 = lVar10 + -7;
  if (lVar10 <= (long)(ulong)uVar26) {
    lVar11 = lVar10;
  }
  *param_4 = *param_4 + ((ulong)uVar26 - lVar11) * 86400000;
  goto LAB_010f28c8;
code_r0x010f1f98:
  iVar6 = sqlite3NotPureFunc(param_1);
  if (iVar6 == 0) {
LAB_010f2dfc:
    uVar8 = strlen(s);
    iVar6 = sqlite3AtoF(s,&local_b8,(uint)uVar8 & 0x3fffffff,1);
    if (iVar6 < 1) {
      return true;
    }
    *(undefined1 *)((long)param_4 + 0x29) = 1;
    param_4[4] = (ulong)local_b8;
    if ((local_b8 < 0.0) || (5373484.5 <= local_b8)) goto joined_r0x010f2ec4;
    *param_4 = (long)(local_b8 * 86400000.0 + 0.5);
  }
  else {
    puVar23 = (ulong *)(param_1[3] + 0x50);
    uVar27 = *puVar23;
    if (uVar27 == 0) {
      piVar9 = (int *)**(undefined8 **)(*param_1 + 0x28);
      if ((*piVar9 < 2) || (*(code **)(piVar9 + 0x22) == (code *)0x0)) {
        iVar6 = (**(code **)(piVar9 + 0x1e))(piVar9,&local_f0);
        *puVar23 = (long)(local_f0 * 86400000.0);
      }
      else {
        iVar6 = (**(code **)(piVar9 + 0x22))(piVar9,puVar23);
      }
      if (iVar6 != 0) {
        *puVar23 = 0;
        *param_4 = 0;
        return true;
      }
      uVar27 = *puVar23;
    }
    *param_4 = uVar27;
    if ((long)uVar27 < 1) {
      return true;
    }
  }
  *(undefined1 *)(param_4 + 5) = 1;
  goto joined_r0x010f2ec4;
code_r0x010f24b8:
  iVar6 = sqlite3NotPureFunc(param_1);
  if (iVar6 != 0) {
    computeJD(param_4);
    lVar10 = localtimeOffset(param_4,param_1,local_ac);
    *(undefined2 *)((long)param_4 + 0x2a) = 0;
    *param_4 = *param_4 + lVar10;
LAB_010f28bc:
    *(undefined1 *)((long)param_4 + 0x2c) = 0;
  }
LAB_010f28c0:
  if (local_ac[0] != 0) {
    return true;
  }
LAB_010f28c8:
  uVar27 = uVar27 + 1;
  if (uVar27 == param_2) goto LAB_010f2ec8;
  goto LAB_010f20cc;
code_r0x010f2ce4:
  pbVar15 = &DAT_010029e5;
  pbVar25 = pbVar24;
  do {
    uVar26 = (uint)*pbVar25;
    if (uVar26 == *pbVar15) {
      if (uVar26 == 0) {
        *(undefined8 *)((long)param_4 + 0xc) = 0x100000001;
        goto LAB_010f28c8;
      }
    }
    else if (sqlite3UpperToLower[uVar26] != sqlite3UpperToLower[(uint)*pbVar15]) break;
    pbVar25 = pbVar25 + 1;
    pbVar15 = pbVar15 + 1;
  } while( true );
  pbVar25 = (byte *)0x100104b;
  do {
    bVar3 = *pbVar24;
    if (bVar3 == *pbVar25) {
      if (bVar3 == 0) goto LAB_010f28c8;
    }
    else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar25]) goto LAB_010f28c0;
    pbVar24 = pbVar24 + 1;
    pbVar25 = pbVar25 + 1;
  } while( true );
code_r0x010f2530:
  if (*(char *)((long)param_4 + 0x29) == '\0') {
LAB_010f26bc:
    pbVar25 = &DAT_01004296;
    pbVar24 = pbVar24 + 1;
    do {
      if ((uint)uVar22 == (uint)*pbVar25) {
        if ((uint)uVar22 == 0) goto code_r0x010f26f0;
      }
      else if (sqlite3UpperToLower[uVar22] != sqlite3UpperToLower[*pbVar25]) goto LAB_010f28c0;
      uVar22 = (ulong)*pbVar24;
      pbVar25 = pbVar25 + 1;
      pbVar24 = pbVar24 + 1;
    } while( true );
  }
  dVar28 = (double)param_4[4] * 1000.0 + 210866760000000.0;
  if ((0.0 <= dVar28) && (dVar28 < 464269060800000.0)) {
    *(undefined1 *)((long)param_4 + 0x2c) = 0;
    *param_4 = (long)(dVar28 + 0.5);
    *(undefined4 *)(param_4 + 5) = 1;
    goto LAB_010f28c8;
  }
  goto LAB_010f28c0;
code_r0x010f26f0:
  iVar6 = sqlite3NotPureFunc(param_1);
  if (iVar6 != 0) {
    if (*(char *)((long)param_4 + 0x2d) != '\0') goto LAB_010f28c8;
    computeJD(param_4);
    lVar10 = localtimeOffset(param_4,param_1,local_ac);
    if (local_ac[0] == 0) {
      *(undefined2 *)((long)param_4 + 0x2a) = 0;
      *(undefined1 *)((long)param_4 + 0x2c) = 0;
      *param_4 = *param_4 - lVar10;
      lVar11 = localtimeOffset(param_4,param_1,local_ac);
      *param_4 = (lVar10 - lVar11) + *param_4;
    }
    *(undefined1 *)((long)param_4 + 0x2d) = 1;
  }
  goto LAB_010f28c0;
}

