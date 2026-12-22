
bool isDate(long *param_1,int param_2,undefined8 *param_3,undefined1 (*param_4) [16])

{
  double dVar1;
  byte bVar2;
  ushort uVar3;
  double *pdVar4;
  byte bVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  byte *pbVar9;
  size_t sVar10;
  long lVar11;
  char *pcVar12;
  byte *pbVar13;
  long lVar14;
  undefined1 (*pauVar15) [16];
  undefined1 *puVar16;
  long lVar17;
  byte *pbVar18;
  uint uVar19;
  ulong uVar20;
  long lVar21;
  long in_FS_OFFSET;
  bool bVar22;
  double dVar23;
  double dVar24;
  int local_84;
  undefined4 local_80;
  undefined4 uStack_7c;
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_4 = (undefined1  [16])0x0;
  param_4[1] = (undefined1  [16])0x0;
  param_4[2] = (undefined1  [16])0x0;
  if (param_2 == 0) {
    iVar7 = sqlite3NotPureFunc();
    if (iVar7 != 0) {
      lVar11 = param_1[3];
      lVar21 = *(long *)(lVar11 + 0x50);
      if (lVar21 == 0) {
        iVar7 = sqlite3OsCurrentTimeInt64(**(undefined8 **)(*param_1 + 0x28),lVar11 + 0x50);
        if (iVar7 != 0) goto LAB_0044d0c1;
        lVar21 = *(long *)(lVar11 + 0x50);
      }
      *(long *)*param_4 = lVar21;
      if (0 < lVar21) {
        param_4[2][8] = 1;
        bVar22 = false;
        goto LAB_0044c7df;
      }
    }
    goto LAB_0044c7da;
  }
  pdVar4 = (double *)*param_3;
  uVar3 = *(ushort *)(pdVar4 + 1);
  if ((byte)aType_70[uVar3 & 0x3f] - 1 < 2) {
    if ((uVar3 & 8) == 0) {
      if ((uVar3 & 0x24) != 0) {
        dVar23 = (double)(long)*pdVar4;
        goto LAB_0044c849;
      }
      if ((uVar3 & 0x12) != 0) {
        dVar23 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar4 + 10),
                                             *(undefined4 *)((long)pdVar4 + 0xc),pdVar4[2]);
        goto LAB_0044c849;
      }
      param_4[2][9] = 1;
      lVar21 = 0;
    }
    else {
      dVar23 = *pdVar4;
LAB_0044c849:
      param_4[2][9] = 1;
      *(double *)param_4[2] = dVar23;
      if ((dVar23 < 0.0) || (5373484.5 <= dVar23)) goto LAB_0044c862;
      lVar21 = (long)(dVar23 * 86400000.0 + 0.5);
    }
    *(long *)*param_4 = lVar21;
    goto LAB_0044c3ed;
  }
  if (((~uVar3 & 0x202) == 0) && (*(char *)((long)pdVar4 + 10) == '\x01')) {
    pbVar9 = (byte *)pdVar4[2];
  }
  else {
    if ((uVar3 & 1) != 0) goto LAB_0044c7da;
    pbVar9 = (byte *)valueToText(pdVar4,1);
  }
  if (pbVar9 == (byte *)0x0) goto LAB_0044c7da;
  bVar2 = *pbVar9;
  pbVar13 = pbVar9;
  if (bVar2 == 0x2d) {
    pbVar13 = pbVar9 + 1;
  }
  iVar7 = getDigits(pbVar13,"40f-21a-21d",&local_84,&local_80,local_78);
  if (iVar7 == 3) {
    bVar5 = pbVar13[10];
    pbVar13 = pbVar13 + 10;
    if ((sqlite3CtypeMap[bVar5] & 1) == 0) goto LAB_0044c753;
    do {
      do {
        bVar5 = pbVar13[1];
        pbVar13 = pbVar13 + 1;
      } while ((sqlite3CtypeMap[bVar5] & 1) != 0);
LAB_0044c753:
    } while (bVar5 == 0x54);
    iVar7 = parseHhMmSs(pbVar13,param_4);
    if (iVar7 != 0) {
      if (*pbVar13 != 0) goto LAB_0044cf60;
      param_4[2][0xb] = 0;
    }
    param_4[2][8] = 0;
    param_4[2][10] = 1;
    iVar7 = local_84;
    if (bVar2 == 0x2d) {
      iVar7 = -local_84;
    }
    *(undefined4 *)param_4[1] = local_78._0_4_;
    *(ulong *)(*param_4 + 8) = CONCAT44(local_80,iVar7);
    if (param_4[2][0xc] != '\0') {
      computeJD_part_0(param_4);
    }
  }
  else {
LAB_0044cf60:
    iVar7 = parseHhMmSs(pbVar9,param_4);
    if (iVar7 != 0) {
      pbVar18 = &DAT_004b7a6a;
      pbVar13 = pbVar9;
      do {
        bVar2 = *pbVar13;
        if (bVar2 == *pbVar18) {
          if (bVar2 == 0) goto code_r0x0044cfbf;
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar18]) goto LAB_0044cfdb;
        pbVar13 = pbVar13 + 1;
        pbVar18 = pbVar18 + 1;
      } while( true );
    }
  }
LAB_0044c862:
  if (1 < param_2) {
LAB_0044c3fc:
    lVar21 = 1;
LAB_0044c420:
    lVar11 = param_3[lVar21];
    if (lVar11 == 0) {
LAB_0044c7d0:
      sqlite3ValueBytes(lVar11,1);
      goto LAB_0044c7da;
    }
    if (((~*(ushort *)(lVar11 + 8) & 0x202) == 0) && (*(char *)(lVar11 + 10) == '\x01')) {
      pbVar9 = *(byte **)(lVar11 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar11 + 8) & 1) != 0) goto LAB_0044c7d0;
      pbVar9 = (byte *)valueToText(lVar11,1);
      lVar11 = param_3[lVar21];
    }
    sqlite3ValueBytes(lVar11,1);
    if (pbVar9 == (byte *)0x0) goto LAB_0044c7da;
    local_84 = 1;
    bVar2 = *pbVar9;
    bVar5 = sqlite3UpperToLower[bVar2];
    if (bVar5 == 0x73) {
      pbVar13 = pbVar9 + 9;
      pcVar12 = "start of ";
      do {
        if ((*pbVar9 == 0) || (sqlite3UpperToLower[*pbVar9] != sqlite3UpperToLower[(byte)*pcVar12]))
        {
          if (sqlite3UpperToLower[*pbVar9] != sqlite3UpperToLower[(byte)*pcVar12])
          goto LAB_0044c7da;
          break;
        }
        pbVar9 = pbVar9 + 1;
        pcVar12 = pcVar12 + 1;
      } while (pbVar9 != pbVar13);
      if (param_4[2][8] == '\0') {
        if (param_4[2][10] != '\0') goto LAB_0044cac6;
        if (param_4[2][0xb] == '\0') goto LAB_0044c7da;
      }
      else if (param_4[2][10] != '\0') goto LAB_0044cac6;
      computeYMD_part_0();
LAB_0044cac6:
      pcVar12 = "month";
      *(undefined2 *)(param_4[2] + 0xb) = 1;
      *(undefined8 *)(param_4[1] + 4) = 0;
      *(undefined8 *)param_4[2] = 0;
      *(undefined2 *)(param_4[2] + 8) = 0;
      pbVar9 = pbVar13;
      do {
        bVar2 = *pbVar9;
        if (bVar2 == *pcVar12) {
          if (bVar2 == 0) goto code_r0x0044cb26;
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)*pcVar12]) {
          pbVar18 = &DAT_004b7a9f;
          pbVar9 = pbVar13;
          goto LAB_0044ced8;
        }
        pbVar9 = pbVar9 + 1;
        pcVar12 = pcVar12 + 1;
      } while( true );
    }
    if (0x73 < bVar5) {
      if (bVar5 == 0x75) {
        pcVar12 = "unixepoch";
        pbVar13 = pbVar9;
        do {
          bVar2 = *pbVar13;
          if (bVar2 == *pcVar12) {
            if (bVar2 == 0) goto code_r0x0044cba6;
          }
          else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)*pcVar12])
          goto LAB_0044cca8;
          pbVar13 = pbVar13 + 1;
          pcVar12 = pcVar12 + 1;
        } while( true );
      }
      if (bVar5 == 0x77) {
        pbVar13 = pbVar9 + 8;
        pbVar18 = &DAT_004b7a86;
        do {
          if ((*pbVar9 == 0) || (sqlite3UpperToLower[*pbVar9] != sqlite3UpperToLower[*pbVar18])) {
            if (sqlite3UpperToLower[*pbVar9] != sqlite3UpperToLower[*pbVar18]) goto LAB_0044c7da;
            break;
          }
          pbVar9 = pbVar9 + 1;
          pbVar18 = pbVar18 + 1;
        } while (pbVar9 != pbVar13);
        sVar10 = strlen((char *)pbVar13);
        iVar7 = sqlite3AtoF(pbVar13,&local_80,(uint)sVar10 & 0x3fffffff,1);
        if (0 < iVar7) {
          dVar23 = (double)CONCAT44(uStack_7c,local_80);
          iVar7 = (int)dVar23;
          if ((((double)iVar7 == dVar23) && (-1 < iVar7)) && (dVar23 < 7.0)) {
            if (param_4[2][10] == '\0') {
              computeYMD_part_0(param_4);
            }
            if (param_4[2][0xb] == '\0') {
              computeHMS_part_0(param_4);
            }
            lVar17 = (long)iVar7;
            param_4[2][0xc] = 0;
            param_4[2][8] = 0;
            pauVar15 = param_4;
            computeJD_part_0();
            lVar11 = *(long *)*pauVar15;
            pauVar15[2][0xc] = 0;
            lVar14 = (((lVar11 + 0x7b98a00) / 86400000 + (lVar11 + 0x7b98a00 >> 0x3f)) -
                     (lVar11 + 0x7b98a00 >> 0x3f)) % 7;
            if (lVar17 < lVar14) {
              lVar14 = lVar14 + -7;
            }
            *(undefined2 *)(pauVar15[2] + 10) = 0;
            *(long *)*pauVar15 = (lVar17 - lVar14) * 86400000 + lVar11;
            goto LAB_0044cb40;
          }
        }
      }
      goto LAB_0044c7da;
    }
    if (bVar5 == 0x6c) {
      pcVar12 = "localtime";
      do {
        bVar2 = *pbVar9;
        if (bVar2 == *pcVar12) {
          if (bVar2 == 0) goto code_r0x0044cc46;
        }
        else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)*pcVar12])
        goto LAB_0044c7da;
        pbVar9 = pbVar9 + 1;
        pcVar12 = pcVar12 + 1;
      } while( true );
    }
    if (0x6c < bVar5) goto LAB_0044c7da;
    if (bVar5 != 0x2d) {
      if (bVar5 < 0x2e) {
        if (bVar5 != 0x2b) goto LAB_0044c7da;
      }
      else if (9 < (byte)(bVar5 - 0x30)) goto LAB_0044c7da;
    }
    bVar5 = pbVar9[1];
    pbVar13 = pbVar9 + 1;
    pbVar18 = pbVar13;
    if ((bVar5 == 0) || (iVar7 = 1, bVar5 == 0x3a)) {
      iVar7 = 1;
    }
    else {
      do {
        if ((sqlite3CtypeMap[bVar5] & 1) != 0) {
          iVar7 = sqlite3AtoF(pbVar9,&local_80,iVar7,1);
          if (0 < iVar7) goto LAB_0044c544;
          goto LAB_0044c7da;
        }
        bVar5 = pbVar18[1];
        pbVar18 = pbVar18 + 1;
        iVar7 = iVar7 + 1;
      } while ((bVar5 != 0) && (bVar5 != 0x3a));
    }
    iVar7 = sqlite3AtoF(pbVar9,&local_80,iVar7,1);
    if (iVar7 < 1) goto LAB_0044c7da;
    if (bVar5 == 0x3a) {
      if ((sqlite3CtypeMap[bVar2] & 4) != 0) {
        pbVar13 = pbVar9;
      }
      local_78 = (undefined1  [16])0x0;
      local_68 = (undefined1  [16])0x0;
      local_58 = (undefined1  [16])0x0;
      iVar7 = parseHhMmSs(pbVar13,local_78);
      if (iVar7 != 0) goto LAB_0044c7da;
      if (local_58[8] == '\0') {
        computeJD_part_0(local_78);
      }
      lVar11 = local_78._0_8_ + -43200000 +
               (((local_78._0_8_ + -43200000) / 86400000 + (local_78._0_8_ + -43200000 >> 0x3f)) -
               (local_78._0_8_ + -43200000 >> 0x3f)) * -86400000;
      if (*pbVar9 == 0x2d) {
        lVar11 = -lVar11;
      }
      if (param_4[2][8] == '\0') {
        computeJD_part_0(param_4);
      }
      *(long *)*param_4 = *(long *)*param_4 + lVar11;
      *(undefined2 *)(param_4[2] + 10) = 0;
      param_4[2][0xc] = 0;
    }
    else {
LAB_0044c544:
      while ((sqlite3CtypeMap[*pbVar18] & 1) != 0) {
        pbVar18 = pbVar18 + 1;
      }
      sVar10 = strlen((char *)pbVar18);
      uVar19 = (uint)sVar10 & 0x3fffffff;
      if (7 < uVar19 - 3) goto LAB_0044c7da;
      if (sqlite3UpperToLower[pbVar18[(long)(int)uVar19 + -1]] == 's') {
        uVar19 = uVar19 - 1;
      }
      uVar20 = (ulong)uVar19;
      if (param_4[2][8] == '\0') {
        computeJD_part_0(param_4);
      }
      dVar23 = (double)CONCAT44(uStack_7c,local_80);
      if (dVar23 < 0.0) {
        dVar24 = -0.5;
      }
      else {
        dVar24 = 0.5;
      }
      pbVar9 = &DAT_004d8b41;
      iVar7 = 0;
      while (((((uint)*pbVar9 != (uint)uVar20 || (*(long *)(pbVar9 + 7) == 0)) ||
              (iVar6 = sqlite3_strnicmp_part_0(*(long *)(pbVar9 + 7),pbVar18,uVar20 & 0xffffffff),
              iVar6 != 0)) ||
             ((dVar23 <= -*(double *)(pbVar9 + 0xf) || (*(double *)(pbVar9 + 0xf) <= dVar23))))) {
        iVar7 = iVar7 + 1;
        pbVar9 = pbVar9 + 0x20;
        if (iVar7 == 6) {
          *(undefined2 *)(param_4[2] + 10) = 0;
          param_4[2][0xc] = 0;
          goto LAB_0044c7da;
        }
      }
      puVar16 = &aXformType;
      if ((&aXformType)[(long)iVar7 * 0x20] == '\x01') {
        pauVar15 = param_4;
        computeYMD_HMS();
        iVar6 = *(int *)(*pauVar15 + 0xc) + (int)dVar23;
        if (iVar6 < 1) {
          iVar8 = iVar6 / 0xc + -1;
        }
        else {
          iVar8 = (iVar6 + -1) / 0xc;
        }
        *(int *)(*param_4 + 8) = *(int *)(*param_4 + 8) + iVar8;
        dVar23 = dVar23 - (double)(int)dVar23;
        *(int *)(*param_4 + 0xc) = iVar6 + iVar8 * -0xc;
LAB_0044d15a:
        param_4[2][8] = 0;
LAB_0044d163:
        computeJD_part_0(param_4);
      }
      else {
        if ((&aXformType)[(long)iVar7 * 0x20] == '\x02') {
          iVar6 = (int)dVar23;
          pauVar15 = param_4;
          computeYMD_HMS();
          *(int *)(*pauVar15 + 8) = *(int *)(*pauVar15 + 8) + iVar6;
          dVar23 = dVar23 - (double)iVar6;
          goto LAB_0044d15a;
        }
        if (param_4[2][8] == '\0') goto LAB_0044d163;
      }
      dVar1 = *(double *)(puVar16 + (long)iVar7 * 0x20 + 0x18);
      *(undefined2 *)(param_4[2] + 10) = 0;
      param_4[2][0xc] = 0;
      *(long *)*param_4 = *(long *)*param_4 + (long)(dVar23 * dVar1 + dVar24);
    }
    goto LAB_0044cb40;
  }
LAB_0044c870:
  if (param_4[2][8] == '\0') {
    computeJD_part_0(param_4);
  }
LAB_0044c87f:
  if (param_4[2][0xe] == '\0') {
    bVar22 = 0x1a6401072fdff < *(ulong *)*param_4;
    goto LAB_0044c7df;
  }
  goto LAB_0044c7da;
code_r0x0044cb26:
  *(undefined4 *)param_4[1] = 1;
  goto LAB_0044cb40;
LAB_0044ced8:
  bVar2 = *pbVar9;
  if (bVar2 == *pbVar18) {
    if (bVar2 == 0) goto code_r0x0044cee6;
  }
  else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar18]) {
    pbVar9 = (byte *)0x4b88cc;
    goto LAB_0044d058;
  }
  pbVar9 = pbVar9 + 1;
  pbVar18 = pbVar18 + 1;
  goto LAB_0044ced8;
code_r0x0044cee6:
  *(undefined8 *)(*param_4 + 0xc) = 0x100000001;
  goto LAB_0044cb40;
LAB_0044d058:
  bVar2 = *pbVar13;
  if (bVar2 == *pbVar9) {
    if (bVar2 == 0) goto LAB_0044cb40;
  }
  else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar9]) goto LAB_0044c7da;
  pbVar13 = pbVar13 + 1;
  pbVar9 = pbVar9 + 1;
  goto LAB_0044d058;
code_r0x0044cc46:
  iVar7 = sqlite3NotPureFunc(param_1);
  if (iVar7 == 0) goto LAB_0044c7da;
  if (param_4[2][8] == '\0') {
    computeJD_part_0(param_4);
  }
  lVar11 = localtimeOffset(param_4,param_1,&local_84);
  param_4[2][0xc] = 0;
  *(undefined2 *)(param_4[2] + 10) = 0;
  *(long *)*param_4 = *(long *)*param_4 + lVar11;
LAB_0044cc95:
  if (local_84 != 0) goto LAB_0044c7da;
LAB_0044cb40:
  lVar21 = lVar21 + 1;
  if (param_2 <= (int)lVar21) goto LAB_0044c870;
  goto LAB_0044c420;
code_r0x0044cba6:
  if (param_4[2][9] == '\0') {
LAB_0044cca8:
    pbVar13 = &DAT_004b7a82;
    do {
      bVar2 = *pbVar9;
      if (bVar2 == *pbVar13) {
        if (bVar2 == 0) goto code_r0x0044cce6;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar13]) goto LAB_0044c7da;
      pbVar9 = pbVar9 + 1;
      pbVar13 = pbVar13 + 1;
    } while( true );
  }
  dVar23 = *(double *)param_4[2] * 1000.0 + 210866760000000.0;
  if ((dVar23 < 0.0) || (464269060800000.0 <= dVar23)) goto LAB_0044c7da;
  param_4[2][0xc] = 0;
  *(undefined4 *)(param_4[2] + 8) = 1;
  *(long *)*param_4 = (long)(dVar23 + 0.5);
  goto LAB_0044cb40;
code_r0x0044cce6:
  iVar7 = sqlite3NotPureFunc(param_1);
  if (iVar7 == 0) goto LAB_0044c7da;
  if (param_4[2][0xd] != '\0') goto LAB_0044cb40;
  if (param_4[2][8] == '\0') {
    computeJD_part_0(param_4);
  }
  lVar11 = localtimeOffset(param_4,param_1,&local_84);
  if (local_84 != 0) {
    param_4[2][0xd] = 1;
    goto LAB_0044c7da;
  }
  *(long *)*param_4 = *(long *)*param_4 - lVar11;
  *(undefined2 *)(param_4[2] + 10) = 0;
  param_4[2][0xc] = 0;
  lVar14 = localtimeOffset(param_4,param_1,&local_84);
  param_4[2][0xd] = 1;
  *(long *)*param_4 = *(long *)*param_4 + (lVar11 - lVar14);
  goto LAB_0044cc95;
code_r0x0044cfbf:
  iVar7 = sqlite3NotPureFunc(param_1);
  if (iVar7 == 0) {
LAB_0044cfdb:
    sVar10 = strlen((char *)pbVar9);
    iVar7 = sqlite3AtoF(pbVar9,local_78,(uint)sVar10 & 0x3fffffff,1);
    if (0 < iVar7) {
      dVar23 = (double)local_78._0_8_;
      goto LAB_0044c849;
    }
  }
  else {
    lVar11 = param_1[3];
    lVar21 = *(long *)(lVar11 + 0x50);
    if (lVar21 == 0) {
      iVar7 = sqlite3OsCurrentTimeInt64(**(undefined8 **)(*param_1 + 0x28),lVar11 + 0x50);
      if (iVar7 != 0) {
LAB_0044d0c1:
        *(undefined8 *)(lVar11 + 0x50) = 0;
        *(undefined8 *)*param_4 = 0;
        goto LAB_0044c7da;
      }
      lVar21 = *(long *)(lVar11 + 0x50);
    }
    *(long *)*param_4 = lVar21;
    if (0 < lVar21) {
LAB_0044c3ed:
      param_4[2][8] = 1;
      if (1 < param_2) goto LAB_0044c3fc;
      goto LAB_0044c87f;
    }
  }
LAB_0044c7da:
  bVar22 = true;
LAB_0044c7df:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar22;
}

