
bool FUN_1400cdd60(longlong *param_1,uint param_2,undefined8 *param_3,ulonglong *param_4)

{
  byte *pbVar1;
  byte bVar2;
  byte bVar3;
  ushort uVar4;
  double *pdVar5;
  int *piVar6;
  double dVar7;
  short sVar8;
  int iVar9;
  bool bVar10;
  int iVar11;
  uint uVar12;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  longlong lVar13;
  undefined8 uVar14;
  byte *pbVar15;
  undefined7 extraout_var_01;
  char *pcVar16;
  char *pcVar17;
  longlong lVar18;
  int iVar19;
  ulonglong uVar20;
  double dVar21;
  int iVar22;
  ulonglong uVar23;
  ulonglong uVar24;
  uint uVar25;
  char cVar26;
  char cVar27;
  byte *pbVar28;
  ulonglong *puVar29;
  double local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  double local_118;
  undefined8 uStack_110;
  undefined4 local_104;
  double local_100;
  longlong *local_f8;
  int local_ec [43];
  
  param_4[4] = 0;
  param_4[5] = 0;
  param_4[2] = 0;
  param_4[3] = 0;
  *param_4 = 0;
  param_4[1] = 0;
  if (param_2 == 0) {
    uVar14 = FUN_1400cf1d0(param_1);
    if ((int)uVar14 == 0) {
      return true;
    }
    uVar24 = *(ulonglong *)(param_1[3] + 0x50);
    if (uVar24 == 0) {
      puVar29 = (ulonglong *)(param_1[3] + 0x50);
      piVar6 = (int *)**(undefined8 **)(*param_1 + 0x28);
      if ((*piVar6 < 2) || (*(code **)(piVar6 + 0x22) == (code *)0x0)) {
        iVar11 = (**(code **)(piVar6 + 0x1e))(piVar6,&local_138);
        *puVar29 = (longlong)(local_138 * 86400000.0);
      }
      else {
        iVar11 = (**(code **)(piVar6 + 0x22))(piVar6,puVar29);
      }
      if (iVar11 != 0) {
        *puVar29 = 0;
        *param_4 = 0;
        return true;
      }
      uVar24 = *puVar29;
    }
    *param_4 = uVar24;
    if ((longlong)uVar24 < 1) {
      return true;
    }
    *(undefined1 *)(param_4 + 5) = 1;
    return false;
  }
  pdVar5 = (double *)*param_3;
  uVar4 = *(ushort *)(pdVar5 + 1);
  local_f8 = param_1;
  if ((byte)((&DAT_1400fd450)[uVar4 & 0x3f] - 1) < 2) {
    if ((uVar4 & 8) == 0) {
      if ((uVar4 & 0x24) == 0) {
        if ((uVar4 & 0x12) == 0) {
          dVar21 = 0.0;
        }
        else {
          dVar21 = FUN_140033c00((longlong)pdVar5);
        }
      }
      else {
        dVar21 = (double)(longlong)*pdVar5;
      }
    }
    else {
      dVar21 = *pdVar5;
    }
    param_4[4] = (ulonglong)dVar21;
    *(undefined1 *)((longlong)param_4 + 0x29) = 1;
    if ((0.0 <= dVar21) && (dVar21 < 5373484.5)) {
      *param_4 = (longlong)(dVar21 * 86400000.0 + 0.5);
      *(undefined1 *)(param_4 + 5) = 1;
    }
    goto joined_r0x0001400cef67;
  }
  if (((~(uint)uVar4 & 0x202) == 0) && (*(char *)((longlong)pdVar5 + 10) == '\x01')) {
    pbVar15 = (byte *)pdVar5[2];
  }
  else {
    if ((uVar4 & 1) != 0) {
      return true;
    }
    pbVar15 = (byte *)FUN_140033110((ulonglong *)pdVar5,1);
  }
  if (pbVar15 == (byte *)0x0) {
    return true;
  }
  bVar2 = *pbVar15;
  uVar24 = (ulonglong)(bVar2 == 0x2d);
  iVar11 = FUN_1400cf470(pbVar15 + uVar24,(byte *)"40f-21a-21d");
  if (iVar11 == 3) {
    pbVar28 = pbVar15 + uVar24 + 9;
    do {
      do {
        pbVar1 = pbVar28 + 1;
        pbVar28 = pbVar28 + 1;
      } while ((ulonglong)*pbVar1 == 0x54);
    } while (((&DAT_1400fd560)[*pbVar1] & 1) != 0);
    bVar10 = FUN_1400cf2b0(pbVar28,(longlong)param_4);
    if ((int)CONCAT71(extraout_var,bVar10) != 0) {
      if (*pbVar28 != 0) goto LAB_1400cdf37;
      *(undefined1 *)((longlong)param_4 + 0x2b) = 0;
    }
    *(undefined1 *)(param_4 + 5) = 0;
    *(undefined1 *)((longlong)param_4 + 0x2a) = 1;
    iVar11 = -local_138._0_4_;
    if (bVar2 != 0x2d) {
      iVar11 = local_138._0_4_;
    }
    *(int *)(param_4 + 1) = iVar11;
    *(int *)((longlong)param_4 + 0xc) = local_ec[0];
    *(undefined4 *)(param_4 + 2) = local_104;
    if (*(char *)((longlong)param_4 + 0x2c) != '\0') {
      FUN_1400cf050((longlong *)param_4);
    }
  }
  else {
LAB_1400cdf37:
    bVar10 = FUN_1400cf2b0(pbVar15,(longlong)param_4);
    if ((int)CONCAT71(extraout_var_00,bVar10) != 0) {
      lVar13 = 0;
      do {
        bVar2 = pbVar15[lVar13];
        if (bVar2 == (&DAT_1401081f3)[lVar13]) {
          if ((ulonglong)bVar2 == 0) goto code_r0x0001400cdf97;
        }
        else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)(&DAT_1401081f3)[lVar13]])
        goto LAB_1400ceea9;
        lVar13 = lVar13 + 1;
      } while( true );
    }
  }
joined_r0x0001400cef67:
  if ((int)param_2 < 2) {
LAB_1400cef6d:
    FUN_1400cf050((longlong *)param_4);
    bVar10 = true;
    if (*(char *)((longlong)param_4 + 0x2e) == '\0') {
      bVar10 = 0x1a6401072fdff < *param_4;
    }
    return bVar10;
  }
  uVar24 = 1;
LAB_1400ce070:
  puVar29 = (ulonglong *)param_3[uVar24];
  if (((~(uint)puVar29[1] & 0x202) == 0) && (*(char *)((longlong)puVar29 + 10) == '\x01')) {
    pbVar15 = (byte *)puVar29[2];
  }
  else if (((uint)puVar29[1] & 1) == 0) {
    pbVar15 = (byte *)FUN_140033110(puVar29,1);
    puVar29 = (ulonglong *)param_3[uVar24];
  }
  else {
    pbVar15 = (byte *)0x0;
  }
  uVar23 = puVar29[1];
  if ((uVar23 & 2) == 0) {
    if ((uVar23 & 0x11) == 0) {
LAB_1400ce0e0:
      FUN_1400330e0(puVar29,1);
    }
  }
  else if (*(char *)((longlong)puVar29 + 10) != '\x01' && (uVar23 & 0x11) == 0) goto LAB_1400ce0e0;
  if (pbVar15 == (byte *)0x0) {
    return true;
  }
  local_ec[0] = 1;
  bVar2 = *pbVar15;
  uVar23 = (ulonglong)bVar2;
  switch((&DAT_1400fd2b0)[uVar23]) {
  case 0x2b:
  case 0x2d:
  case 0x30:
  case 0x31:
  case 0x32:
  case 0x33:
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    lVar13 = 1;
    pbVar28 = pbVar15;
    while( true ) {
      bVar3 = pbVar15[lVar13];
      if (((bVar3 == 0) || (bVar3 == 0x3a)) || (((&DAT_1400fd560)[bVar3] & 1) != 0)) break;
      lVar13 = lVar13 + 1;
      pbVar28 = pbVar28 + 1;
    }
    iVar11 = FUN_140033c30(pbVar15,&local_100,(uint)lVar13,1);
    if (iVar11 < 1) {
      return true;
    }
    if (bVar3 == 0x3a) {
      local_118 = 0.0;
      uStack_110 = 0;
      local_128 = 0;
      uStack_120 = 0;
      local_138 = 0.0;
      uStack_130 = 0;
      bVar10 = FUN_1400cf2b0(pbVar15 + ((byte)(bVar2 - 0x3a) < 0xf6),(longlong)&local_138);
      if ((int)CONCAT71(extraout_var_01,bVar10) != 0) goto switchD_1400ce124_caseD_2c;
      if ((char)uStack_110 == '\0') {
        if (uStack_110._2_1_ == '\0') {
          iVar11 = 2000;
          iVar19 = 1;
          iVar9 = 1;
joined_r0x0001400ce84a:
          if (uStack_110._1_1_ == '\0') {
            iVar22 = iVar19 + 0xc;
            if (2 < iVar19) {
              iVar22 = iVar19;
            }
            iVar11 = iVar11 - (uint)(iVar19 < 3);
            sVar8 = (short)((uint)(iVar11 * -0x147b) >> 0x10);
            dVar21 = (double)(longlong)
                             (((double)(int)(iVar9 + (iVar11 * 0x8ead + 0xa445afcU) / 100 +
                                             (iVar22 * 0x4ab51 + 0x4ab51) / 10000 +
                                            ((iVar11 * 0x147b >> 0x15) - (iVar11 * 0x147b >> 0x1f))
                                            + (int)(short)(((sVar8 >> 3) - (sVar8 >> 0xf)) + 2)) +
                              -1524.5) * 86400000.0);
            if (uStack_110._3_1_ != '\0') {
              dVar21 = (double)((longlong)dVar21 +
                               (longlong)(local_118 * 1000.0) +
                               (longlong)(int)uStack_120 * 60000 +
                               (longlong)local_128._4_4_ * 3600000);
              if (uStack_110._4_1_ != '\0') {
                dVar21 = (double)((longlong)dVar21 + (longlong)uStack_120._4_4_ * -60000);
              }
            }
            goto LAB_1400ce852;
          }
        }
        else if (0xffffc686 < (int)uStack_130 - 10000U) {
          iVar11 = (int)uStack_130;
          iVar19 = uStack_130._4_4_;
          iVar9 = (int)local_128;
          goto joined_r0x0001400ce84a;
        }
        dVar21 = 0.0;
      }
      else {
        dVar21 = local_138;
      }
LAB_1400ce852:
      lVar18 = ((longlong)dVar21 + -43200000) % 86400000;
      lVar13 = -lVar18;
      if (*pbVar15 != 0x2d) {
        lVar13 = lVar18;
      }
      FUN_1400cf050((longlong *)param_4);
      *(undefined2 *)((longlong)param_4 + 0x2a) = 0;
      *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
      *param_4 = *param_4 + lVar13;
      local_ec[0] = 0;
      goto switchD_1400ce124_caseD_2c;
    }
    do {
      pbVar15 = pbVar28;
      pbVar28 = pbVar15 + 1;
    } while (((&DAT_1400fd560)[pbVar15[1]] & 1) != 0);
    uVar12 = FUN_1400d1d60((longlong)pbVar28);
    if ((uVar12 & 0x3fffffff) - 0xb < 0xfffffff8) goto switchD_1400ce124_caseD_2c;
    uVar12 = (uVar12 & 0x3fffffff) - (uint)((pbVar15[uVar12 & 0x3fffffff] & 0xdf) == 0x53);
    FUN_1400cf050((longlong *)param_4);
    dVar7 = local_100;
    local_ec[0] = 1;
    dVar21 = *(double *)(&DAT_1400fcf18 + (ulonglong)(local_100 < 0.0) * 8);
    lVar13 = 0;
    do {
      if (uVar12 == (byte)(&DAT_140108291)[lVar13 * 0x20]) {
        lVar18 = 0;
        uVar25 = uVar12 + 1;
        do {
          if ((ulonglong)(byte)(&PTR_s_second_140108298)[lVar13 * 4][lVar18] == 0) {
            cVar27 = (&DAT_1400fd2b0)[pbVar28[lVar18]];
            cVar26 = '\0';
LAB_1400ce2ed:
            if (cVar26 != cVar27) goto LAB_1400ce270;
            break;
          }
          cVar26 = (&DAT_1400fd2b0)[(byte)(&PTR_s_second_140108298)[lVar13 * 4][lVar18]];
          cVar27 = (&DAT_1400fd2b0)[pbVar28[lVar18]];
          if (cVar26 != cVar27) goto LAB_1400ce2ed;
          uVar25 = uVar25 - 1;
          lVar18 = lVar18 + 1;
        } while (1 < uVar25);
        if ((-(double)(&DAT_1401082a0)[lVar13 * 4] < local_100) &&
           (local_100 < (double)(&DAT_1401082a0)[lVar13 * 4])) {
          if ((&DAT_140108290)[lVar13 * 0x20] == '\x02') {
            iVar11 = (int)local_100;
            FUN_1400cf880(param_4);
            *(int *)(param_4 + 1) = (int)param_4[1] + iVar11;
LAB_1400ce922:
            *(undefined1 *)(param_4 + 5) = 0;
            dVar7 = dVar7 - (double)(int)dVar7;
          }
          else if ((&DAT_140108290)[lVar13 * 0x20] == '\x01') {
            FUN_1400cf880(param_4);
            iVar11 = *(int *)((longlong)param_4 + 0xc) + (int)dVar7;
            if (iVar11 == 0 || SCARRY4(*(int *)((longlong)param_4 + 0xc),(int)dVar7) != iVar11 < 0)
            {
              uVar12 = -((0xcU - iVar11) / 0xc);
            }
            else {
              uVar12 = (iVar11 - 1U) / 0xc;
            }
            *(uint *)(param_4 + 1) = (int)param_4[1] + uVar12;
            *(uint *)((longlong)param_4 + 0xc) = iVar11 + uVar12 * -0xc;
            goto LAB_1400ce922;
          }
          FUN_1400cf050((longlong *)param_4);
          *param_4 = *param_4 + (longlong)(dVar7 * (double)(&DAT_1401082a8)[lVar13 * 4] + dVar21);
          local_ec[0] = 0;
          break;
        }
      }
LAB_1400ce270:
      lVar13 = lVar13 + 1;
    } while (lVar13 != 6);
    goto LAB_1400ce956;
  default:
    goto switchD_1400ce124_caseD_2c;
  case 0x6c:
    lVar13 = 0;
    do {
      if ((byte)uVar23 == "localtime"[lVar13]) {
        if ((byte)uVar23 == 0) goto code_r0x0001400ce4a2;
      }
      else if ((&DAT_1400fd2b0)[uVar23] != (&DAT_1400fd2b0)[(byte)"localtime"[lVar13]])
      goto switchD_1400ce124_caseD_2c;
      uVar23 = (ulonglong)pbVar15[lVar13 + 1];
      lVar13 = lVar13 + 1;
    } while( true );
  case 0x73:
    cVar26 = '\0';
    if (bVar2 == 0) {
      pcVar17 = "start of ";
LAB_1400ceba3:
      if (cVar26 != (&DAT_1400fd2b0)[(byte)*pcVar17]) goto switchD_1400ce124_caseD_2c;
    }
    else {
      bVar2 = pbVar15[1];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "tart of ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x54) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "tart of ";
LAB_1400ceba0:
        cVar26 = *pcVar16;
        goto LAB_1400ceba3;
      }
      bVar2 = pbVar15[2];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "art of ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x41) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "art of ";
        goto LAB_1400ceba0;
      }
      bVar2 = pbVar15[3];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "rt of ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x52) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "rt of ";
        goto LAB_1400ceba0;
      }
      bVar2 = pbVar15[4];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "t of ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x54) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "t of ";
        goto LAB_1400ceba0;
      }
      uVar23 = (ulonglong)pbVar15[5];
      if (uVar23 == 0) {
        pcVar17 = " of ";
        goto LAB_1400ceba3;
      }
      if (uVar23 != 0x20) {
        pcVar16 = &DAT_1400fd2b0 + uVar23;
        pcVar17 = " of ";
        goto LAB_1400ceba0;
      }
      bVar2 = pbVar15[6];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "of ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x4f) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "of ";
        goto LAB_1400ceba0;
      }
      bVar2 = pbVar15[7];
      if ((ulonglong)bVar2 == 0) {
        pcVar17 = "f ";
        goto LAB_1400ceba3;
      }
      if ((bVar2 & 0xdf) != 0x46) {
        pcVar16 = &DAT_1400fd2b0 + bVar2;
        pcVar17 = "f ";
        goto LAB_1400ceba0;
      }
      uVar23 = (ulonglong)pbVar15[8];
      pcVar17 = " ";
      if (uVar23 == 0) goto LAB_1400ceba3;
      if (uVar23 != 0x20) {
        pcVar16 = &DAT_1400fd2b0 + uVar23;
        pcVar17 = " ";
        goto LAB_1400ceba0;
      }
    }
    if ((char)param_4[5] == '\0') {
      if (*(char *)((longlong)param_4 + 0x2a) != '\0') goto LAB_1400ced46;
      if (*(char *)((longlong)param_4 + 0x2b) == '\0') goto switchD_1400ce124_caseD_2c;
      param_4[1] = 0x1000007d0;
      iVar11 = 1;
      lVar13 = 0x10;
    }
    else {
      if (*(char *)((longlong)param_4 + 0x2a) != '\0') goto LAB_1400ced46;
      if (0x1a6401072fdff < *param_4) {
        param_4[4] = 0;
        param_4[5] = 0;
        param_4[2] = 0;
        param_4[3] = 0;
        *param_4 = 0;
        param_4[1] = 0;
        *(undefined1 *)((longlong)param_4 + 0x2e) = 1;
        goto LAB_1400ced46;
      }
      uVar23 = (*param_4 + 43200000) / 86400000;
      iVar19 = (int)(((double)uVar23 + -1867216.25) / 36524.25);
      iVar11 = iVar19 + 3;
      if (-1 < iVar19) {
        iVar11 = iVar19;
      }
      iVar11 = ((iVar19 + (int)uVar23) - (iVar11 >> 2)) + 0x5f5;
      uVar12 = (uint)(((double)iVar11 + -122.1) / 365.25);
      iVar11 = iVar11 - ((uVar12 & 0x7fff) * 0x8ead) / 100;
      dVar21 = (double)iVar11 / 30.6001;
      iVar19 = (int)dVar21;
      *(int *)(param_4 + 2) = iVar11 - (int)((double)(int)dVar21 * 30.6001);
      iVar19 = (-(uint)(iVar19 < 0xe) | 0xfffffff3) + iVar19;
      *(int *)((longlong)param_4 + 0xc) = iVar19;
      iVar11 = (2 < iVar19 ^ 0xffffed95) + uVar12;
      lVar13 = 8;
    }
    *(int *)((longlong)param_4 + lVar13) = iVar11;
    *(undefined1 *)((longlong)param_4 + 0x2a) = 1;
LAB_1400ced46:
    *(undefined2 *)((longlong)param_4 + 0x2b) = 1;
    *(undefined8 *)((longlong)param_4 + 0x14) = 0;
    param_4[4] = 0;
    *(undefined2 *)(param_4 + 5) = 0;
    lVar13 = 0;
    do {
      bVar2 = pbVar15[lVar13 + 9];
      if (bVar2 == "month"[lVar13]) {
        if ((ulonglong)bVar2 == 0) {
          *(undefined4 *)(param_4 + 2) = 1;
          break;
        }
      }
      else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)"month"[lVar13]])
      goto code_r0x0001400ced96;
      lVar13 = lVar13 + 1;
    } while( true );
  case 0x75:
    lVar13 = 0;
    uVar20 = uVar23;
    do {
      if ((byte)uVar20 == "unixepoch"[lVar13]) {
        if ((byte)uVar20 == 0) goto code_r0x0001400ce50f;
      }
      else if ((&DAT_1400fd2b0)[uVar20] != (&DAT_1400fd2b0)[(byte)"unixepoch"[lVar13]])
      goto LAB_1400ce771;
      uVar20 = (ulonglong)pbVar15[lVar13 + 1];
      lVar13 = lVar13 + 1;
    } while( true );
  case 0x77:
    cVar26 = '\0';
    if (bVar2 == 0) {
      pbVar28 = &DAT_14010823c;
LAB_1400cea80:
      if (cVar26 != (&DAT_1400fd2b0)[*pbVar28]) goto switchD_1400ce124_caseD_2c;
    }
    else {
      bVar2 = pbVar15[1];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_14010823d;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x45) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_14010823d;
LAB_1400cea7d:
        cVar26 = *pcVar17;
        goto LAB_1400cea80;
      }
      bVar2 = pbVar15[2];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_14010823e;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x45) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_14010823e;
        goto LAB_1400cea7d;
      }
      bVar2 = pbVar15[3];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_14010823f;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x4b) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_14010823f;
        goto LAB_1400cea7d;
      }
      bVar2 = pbVar15[4];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_140108240;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x44) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_140108240;
        goto LAB_1400cea7d;
      }
      bVar2 = pbVar15[5];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_140108241;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x41) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_140108241;
        goto LAB_1400cea7d;
      }
      bVar2 = pbVar15[6];
      if ((ulonglong)bVar2 == 0) {
        pbVar28 = &DAT_140108242;
        goto LAB_1400cea80;
      }
      if ((bVar2 & 0xdf) != 0x59) {
        pcVar17 = &DAT_1400fd2b0 + bVar2;
        pbVar28 = &DAT_140108242;
        goto LAB_1400cea7d;
      }
      uVar23 = (ulonglong)pbVar15[7];
      pbVar28 = &DAT_140108243;
      if (uVar23 == 0) goto LAB_1400cea80;
      if (uVar23 != 0x20) {
        pcVar17 = &DAT_1400fd2b0 + uVar23;
        pbVar28 = &DAT_140108243;
        goto LAB_1400cea7d;
      }
    }
    uVar12 = FUN_1400d1d60((longlong)(pbVar15 + 8));
    iVar11 = FUN_140033c30(pbVar15 + 8,&local_100,uVar12 & 0x3fffffff,1);
    if ((((iVar11 < 1) || (7.0 <= local_100)) || (uVar12 = (uint)local_100, (int)uVar12 < 0)) ||
       ((local_100 != (double)(int)local_100 || (NAN(local_100) || NAN((double)(int)local_100)))))
    goto switchD_1400ce124_caseD_2c;
    FUN_1400cf880(param_4);
    *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
    *(undefined1 *)(param_4 + 5) = 0;
    FUN_1400cf050((longlong *)param_4);
    lVar13 = (longlong)(*param_4 + 0x7b98a00) / 86400000;
    lVar18 = (lVar13 / 7) * -7 + -7 + lVar13;
    if (lVar13 % 7 <= (longlong)(ulonglong)uVar12) {
      lVar18 = lVar13 % 7;
    }
    *param_4 = ((ulonglong)uVar12 - lVar18) * 86400000 + *param_4;
    *(undefined2 *)((longlong)param_4 + 0x2a) = 0;
    *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
  }
  goto LAB_1400ce96c;
code_r0x0001400cdf97:
  uVar14 = FUN_1400cf1d0(local_f8);
  if ((int)uVar14 == 0) {
LAB_1400ceea9:
    uVar12 = FUN_1400d1d60((longlong)pbVar15);
    iVar11 = FUN_140033c30(pbVar15,&local_100,uVar12 & 0x3fffffff,1);
    if (iVar11 < 1) {
      return true;
    }
    param_4[4] = (ulonglong)local_100;
    *(undefined1 *)((longlong)param_4 + 0x29) = 1;
    if ((local_100 < 0.0) || (5373484.5 <= local_100)) goto joined_r0x0001400cef67;
    *param_4 = (longlong)(local_100 * 86400000.0 + 0.5);
  }
  else {
    uVar24 = *(ulonglong *)(local_f8[3] + 0x50);
    if (uVar24 == 0) {
      puVar29 = (ulonglong *)(local_f8[3] + 0x50);
      piVar6 = (int *)**(undefined8 **)(*local_f8 + 0x28);
      if ((*piVar6 < 2) || (*(code **)(piVar6 + 0x22) == (code *)0x0)) {
        iVar11 = (**(code **)(piVar6 + 0x1e))(piVar6,&local_138);
        *puVar29 = (longlong)(local_138 * 86400000.0);
      }
      else {
        iVar11 = (**(code **)(piVar6 + 0x22))(piVar6,puVar29);
      }
      if (iVar11 != 0) {
        *puVar29 = 0;
        *param_4 = 0;
        return true;
      }
      uVar24 = *puVar29;
    }
    *param_4 = uVar24;
    if ((longlong)uVar24 < 1) {
      return true;
    }
  }
  *(undefined1 *)(param_4 + 5) = 1;
  goto joined_r0x0001400cef67;
code_r0x0001400ce50f:
  if (*(char *)((longlong)param_4 + 0x29) == '\0') {
LAB_1400ce771:
    lVar13 = 0;
    do {
      if ((byte)uVar23 == (&DAT_140108238)[lVar13]) {
        if ((byte)uVar23 == 0) goto code_r0x0001400ce7b2;
      }
      else if ((&DAT_1400fd2b0)[uVar23] != (&DAT_1400fd2b0)[(byte)(&DAT_140108238)[lVar13]])
      goto switchD_1400ce124_caseD_2c;
      uVar23 = (ulonglong)pbVar15[lVar13 + 1];
      lVar13 = lVar13 + 1;
    } while( true );
  }
  dVar21 = (double)param_4[4] * 1000.0 + 210866760000000.0;
  if ((0.0 <= dVar21) && (dVar21 < 464269060800000.0)) {
    *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
    *param_4 = (longlong)(dVar21 + 0.5);
    *(undefined4 *)(param_4 + 5) = 1;
    goto LAB_1400ce96c;
  }
  goto switchD_1400ce124_caseD_2c;
code_r0x0001400ce7b2:
  uVar14 = FUN_1400cf1d0(local_f8);
  if ((int)uVar14 != 0) {
    if (*(char *)((longlong)param_4 + 0x2d) != '\0') goto LAB_1400ce96c;
    FUN_1400cf050((longlong *)param_4);
    lVar13 = FUN_1400cf570(param_4,local_f8,local_ec);
    if (local_ec[0] == 0) {
      *param_4 = *param_4 - lVar13;
      *(undefined2 *)((longlong)param_4 + 0x2a) = 0;
      *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
      lVar18 = FUN_1400cf570(param_4,local_f8,local_ec);
      *param_4 = *param_4 + (lVar13 - lVar18);
    }
    *(undefined1 *)((longlong)param_4 + 0x2d) = 1;
  }
  goto switchD_1400ce124_caseD_2c;
code_r0x0001400ced96:
  lVar13 = 0;
  do {
    bVar2 = pbVar15[lVar13 + 9];
    if (bVar2 == (&DAT_140108255)[lVar13]) {
      if ((ulonglong)bVar2 == 0) {
        *(undefined8 *)((longlong)param_4 + 0xc) = 0x100000001;
        goto LAB_1400ce96c;
      }
    }
    else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)(&DAT_140108255)[lVar13]]) break;
    lVar13 = lVar13 + 1;
  } while( true );
  lVar13 = 0;
  do {
    bVar2 = pbVar15[lVar13 + 9];
    if (bVar2 == (&DAT_14010825a)[lVar13]) {
      if ((ulonglong)bVar2 == 0) goto LAB_1400ce96c;
    }
    else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[(byte)(&DAT_14010825a)[lVar13]])
    goto switchD_1400ce124_caseD_2c;
    lVar13 = lVar13 + 1;
  } while( true );
code_r0x0001400ce4a2:
  uVar14 = FUN_1400cf1d0(local_f8);
  if ((int)uVar14 != 0) {
    FUN_1400cf050((longlong *)param_4);
    lVar13 = FUN_1400cf570(param_4,local_f8,local_ec);
    *param_4 = *param_4 + lVar13;
LAB_1400ce956:
    *(undefined2 *)((longlong)param_4 + 0x2a) = 0;
    *(undefined1 *)((longlong)param_4 + 0x2c) = 0;
  }
switchD_1400ce124_caseD_2c:
  if (local_ec[0] != 0) {
    return true;
  }
LAB_1400ce96c:
  uVar24 = uVar24 + 1;
  if (uVar24 == param_2) goto LAB_1400cef6d;
  goto LAB_1400ce070;
}

