
void sqlite3AddColumn(long *param_1,byte *param_2,ulong param_3,byte *param_4,ulong param_5)

{
  ____u8 puVar1;
  long *plVar2;
  byte bVar3;
  short sVar4;
  short sVar5;
  undefined1 uVar6;
  int iVar7;
  ____u8 dest;
  undefined8 *puVar8;
  usize uVar9;
  uint uVar10;
  byte *pbVar11;
  undefined8 uVar12;
  char cVar13;
  ulong uVar14;
  long lVar15;
  ulong uVar16;
  ulong uVar17;
  byte bVar18;
  undefined *puVar19;
  long lVar20;
  char *pcVar21;
  long lVar22;
  char *pcVar23;
  long lVar24;
  undefined8 *puVar25;
  char cVar26;
  undefined1 local_6c;
  char local_64;
  
  puVar25 = (undefined8 *)param_1[0x27];
  if (puVar25 == (undefined8 *)0x0) {
    return;
  }
  lVar24 = *param_1;
  if (*(int *)(lVar24 + 0x90) <= (int)*(short *)((long)puVar25 + 0x36)) {
    sqlite3ErrorMsg(param_1,"too many columns on %s",*puVar25);
    return;
  }
  if (((*(byte *)((long)param_1 + 0x10c) < 2) && (uVar10 = (uint)param_3, 1 < uVar10)) &&
     ((char)sqlite3CtypeMap[*param_2] < '\0')) {
    if (1 < uVar10 - 1) {
      uVar16 = 1;
      do {
        if ((char)sqlite3CtypeMap[param_2[uVar16]] < '\0') goto LAB_01088f70;
        uVar16 = uVar16 + 1;
      } while (uVar10 - 1 != uVar16);
    }
    param_2 = param_2 + 1;
    param_3 = (ulong)(uVar10 - 2) | param_3 & 0xffffffff00000000;
  }
LAB_01088f70:
  uVar10 = (uint)param_5;
  if (uVar10 < 0x10) {
LAB_01089200:
    if ((uint)param_5 < 3) goto LAB_01089430;
  }
  else if (param_4 != (byte *)0x0) {
    uVar16 = (ulong)(uVar10 - 6);
    pbVar11 = param_4 + uVar16;
    bVar18 = *pbVar11;
    if (bVar18 == 0) {
      pbVar11 = &DAT_0100164a;
      cVar13 = '\0';
LAB_010890d4:
      if (cVar13 != sqlite3UpperToLower[*pbVar11]) goto LAB_01089208;
    }
    else {
      if ((bVar18 & 0xdf) != 0x41) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164a;
LAB_010890d0:
        cVar13 = *pcVar21;
        goto LAB_010890d4;
      }
      bVar18 = pbVar11[1];
      if (bVar18 == 0) {
        pbVar11 = &DAT_0100164b;
        cVar13 = '\0';
        goto LAB_010890d4;
      }
      if ((bVar18 & 0xdf) != 0x4c) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164b;
        goto LAB_010890d0;
      }
      bVar18 = pbVar11[2];
      if (bVar18 == 0) {
        pbVar11 = &DAT_0100164c;
        cVar13 = '\0';
        goto LAB_010890d4;
      }
      if ((bVar18 & 0xdf) != 0x57) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164c;
        goto LAB_010890d0;
      }
      bVar18 = pbVar11[3];
      if (bVar18 == 0) {
        pbVar11 = &DAT_0100164d;
        cVar13 = '\0';
        goto LAB_010890d4;
      }
      if ((bVar18 & 0xdf) != 0x41) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164d;
        goto LAB_010890d0;
      }
      bVar18 = pbVar11[4];
      if (bVar18 == 0) {
        pbVar11 = &DAT_0100164e;
        cVar13 = '\0';
        goto LAB_010890d4;
      }
      if ((bVar18 & 0xdf) != 0x59) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164e;
        goto LAB_010890d0;
      }
      bVar18 = pbVar11[5];
      if (bVar18 == 0) {
        cVar13 = '\0';
        pbVar11 = &DAT_0100164f;
        goto LAB_010890d4;
      }
      if ((bVar18 & 0xdf) != 0x53) {
        pcVar21 = sqlite3UpperToLower + bVar18;
        pbVar11 = &DAT_0100164f;
        goto LAB_010890d0;
      }
    }
    uVar14 = 0;
    pbVar11 = param_4;
    do {
      pbVar11 = pbVar11 + -1;
      if (uVar16 == uVar14) goto LAB_0108942c;
      uVar14 = uVar14 + 1;
    } while ((sqlite3CtypeMap[pbVar11[uVar16]] & 1) != 0);
    param_5 = (uVar10 - 5) - uVar14;
    if ((uVar16 - uVar14) + 1 < 9) {
      param_5 = param_5 & 0xffffffff;
      goto LAB_01089200;
    }
    pbVar11 = param_4 + (((uVar10 - 6) - (int)uVar14) - 8);
    bVar18 = *pbVar11;
    if (bVar18 == 0) {
      pcVar21 = "generated";
      cVar13 = '\0';
LAB_010893ec:
      if (cVar13 != sqlite3UpperToLower[(byte)*pcVar21]) {
        param_5 = param_5 & 0xffffffff;
        goto LAB_01089208;
      }
    }
    else {
      if ((bVar18 & 0xdf) != 0x47) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "generated";
LAB_010893e8:
        cVar13 = *pcVar23;
        goto LAB_010893ec;
      }
      bVar18 = pbVar11[1];
      if (bVar18 == 0) {
        pcVar21 = "enerated";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x45) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "enerated";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[2];
      if (bVar18 == 0) {
        pcVar21 = "nerated";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x4e) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "nerated";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[3];
      if (bVar18 == 0) {
        pcVar21 = "erated";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x45) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "erated";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[4];
      if (bVar18 == 0) {
        pcVar21 = "rated";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x52) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "rated";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[5];
      if (bVar18 == 0) {
        pcVar21 = "ated";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x41) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "ated";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[6];
      if (bVar18 == 0) {
        pcVar21 = "ted";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x54) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "ted";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[7];
      if (bVar18 == 0) {
        pcVar21 = "ed";
        cVar13 = '\0';
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x45) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "ed";
        goto LAB_010893e8;
      }
      bVar18 = pbVar11[8];
      if (bVar18 == 0) {
        cVar13 = '\0';
        pcVar21 = "d";
        goto LAB_010893ec;
      }
      if ((bVar18 & 0xdf) != 0x44) {
        pcVar23 = sqlite3UpperToLower + bVar18;
        pcVar21 = "d";
        goto LAB_010893e8;
      }
    }
    param_5 = (uVar10 - 0xd) - uVar14;
    uVar16 = (uVar10 - 0xe) - uVar14 & 0xffffffff;
    do {
      if (uVar16 == 0) goto LAB_0108942c;
      param_5 = (ulong)((int)param_5 - 1);
      lVar22 = uVar16 - 1;
      uVar16 = uVar16 - 1;
    } while ((sqlite3CtypeMap[param_4[lVar22]] & 1) != 0);
    goto LAB_01089200;
  }
LAB_01089208:
  if ((char)sqlite3CtypeMap[*param_4] < '\0') {
    uVar16 = 1;
    do {
      if ((char)sqlite3CtypeMap[param_4[uVar16]] < '\0') goto LAB_01089244;
      uVar16 = uVar16 + 1;
    } while ((int)param_5 - 1 != uVar16);
    param_5 = (ulong)((int)param_5 - 2);
    param_4 = param_4 + 1;
  }
LAB_01089244:
  uVar16 = 0;
  do {
    if (((uint)param_5 == (uint)(byte)(&sqlite3StdTypeLen)[uVar16]) &&
       (puVar19 = (&sqlite3StdType)[uVar16], puVar19 != (undefined *)0x0)) {
      lVar22 = 0;
      uVar10 = (uint)param_5 + 1;
      while ((ulong)param_4[lVar22] != 0) {
        cVar13 = sqlite3UpperToLower[param_4[lVar22]];
        cVar26 = sqlite3UpperToLower[(byte)puVar19[lVar22]];
        if (cVar13 != cVar26) goto LAB_01089268;
        uVar10 = uVar10 - 1;
        lVar22 = lVar22 + 1;
        if (uVar10 < 2) goto LAB_010892c4;
      }
      cVar13 = '\0';
      cVar26 = sqlite3UpperToLower[(byte)puVar19[lVar22]];
LAB_01089268:
      if (cVar13 == cVar26) {
LAB_010892c4:
        cVar13 = "CADDEBnth_value"[uVar16];
        param_5 = 0;
        local_6c = 5;
        if ((uVar16 & 3) != 1) {
          local_6c = 1;
        }
        local_64 = (char)uVar16 * '\x10' + '\x10';
        goto LAB_01089440;
      }
    }
    uVar16 = uVar16 + 1;
  } while (uVar16 != 6);
LAB_01089430:
  local_64 = '\0';
  local_6c = 1;
  cVar13 = 'A';
LAB_01089440:
  uVar14 = param_3 & 0xffffffff;
  uVar16 = param_5 & 0xffffffff;
  lVar22 = uVar14 + uVar16;
  if ((int)param_5 != 0) {
    lVar22 = lVar22 + 1;
  }
  if (lVar24 == 0) {
    dest = (____u8)sqlite3Malloc(lVar22 + 1);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(lVar24,lVar22 + 1);
  }
  if (dest == (____u8)0x0) {
    return;
  }
  if ((3 < *(byte *)((long)param_1 + 0x10c)) || (*(byte *)((long)param_1 + 0x10c) == 2)) {
    if (*param_1 == 0) {
      puVar8 = (undefined8 *)sqlite3Malloc(0x20);
    }
    else {
      puVar8 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
    }
    if (puVar8 != (undefined8 *)0x0) {
      puVar8[2] = param_3;
      puVar8[3] = 0;
      lVar22 = param_1[0x31];
      *puVar8 = dest;
      puVar8[1] = param_2;
      param_1[0x31] = (long)puVar8;
      puVar8[3] = lVar22;
    }
  }
  memcpyFast(dest,param_2,uVar14);
  dest[uVar14] = 0;
  bVar18 = *dest;
  uVar14 = (ulong)bVar18;
  if ((char)sqlite3CtypeMap[uVar14] < '\0') {
    uVar14 = 0;
    bVar3 = 0x5d;
    if (bVar18 != 0x5b) {
      bVar3 = bVar18;
    }
    uVar17 = 1;
    while( true ) {
      bVar18 = dest[(int)uVar17];
      if ((dest[(int)uVar17] == bVar3) &&
         (uVar17 = (long)(int)uVar17 + 1, bVar18 = bVar3, dest[uVar17] != bVar3)) break;
      dest[uVar14] = bVar18;
      uVar14 = uVar14 + 1;
      uVar17 = (ulong)((int)uVar17 + 1);
    }
    dest[uVar14 & 0xffffffff] = 0;
    uVar14 = (ulong)*dest;
  }
  cVar26 = '\0';
  if ((int)uVar14 != 0) {
    pbVar11 = dest;
    do {
      pbVar11 = pbVar11 + 1;
      pcVar21 = sqlite3UpperToLower + uVar14;
      uVar14 = (ulong)*pbVar11;
      cVar26 = *pcVar21 + cVar26;
    } while (*pbVar11 != 0);
  }
  lVar22 = (long)*(short *)((long)puVar25 + 0x36);
  if (lVar22 < 1) {
    uVar14 = puVar25[1];
  }
  else {
    uVar14 = puVar25[1];
    lVar15 = 0;
    do {
      plVar2 = (long *)(uVar14 + lVar15 * 0x10);
      if (*(char *)((long)plVar2 + 0xb) == cVar26) {
        lVar20 = 0;
        do {
          bVar18 = dest[lVar20];
          bVar3 = *(byte *)(*plVar2 + lVar20);
          if (bVar18 == bVar3) {
            if (bVar18 == 0) {
              sqlite3ErrorMsg(param_1,"duplicate column name: %s",dest);
              goto joined_r0x010895a8;
            }
          }
          else if (sqlite3UpperToLower[bVar18] != sqlite3UpperToLower[bVar3]) break;
          lVar20 = lVar20 + 1;
        } while( true );
      }
      lVar15 = lVar15 + 1;
    } while (lVar15 != lVar22);
  }
  uVar17 = lVar22 * 0x10 + 0x10;
  if (uVar14 == 0) {
    uVar14 = sqlite3DbMallocRawNN(lVar24,uVar17);
  }
  else {
    if (uVar14 < *(ulong *)(lVar24 + 0x1e8)) {
      if (uVar14 < *(ulong *)(lVar24 + 0x1d8)) {
        if ((*(ulong *)(lVar24 + 0x1e0) <= uVar14) && (uVar17 <= *(ushort *)(lVar24 + 0x19e)))
        goto LAB_0108972c;
      }
      else if (uVar17 < 0x81) goto LAB_0108972c;
    }
    uVar14 = dbReallocFinish(lVar24);
  }
  if (uVar14 == 0) {
joined_r0x010895a8:
    if (lVar24 != 0) {
      if (*(long *)(lVar24 + 0x2f8) != 0) {
        measureAllocationSize(lVar24,dest);
        return;
      }
      if (dest < *(____u8 *)(lVar24 + 0x1e8)) {
        if (*(____u8 *)(lVar24 + 0x1d8) <= dest) {
          uVar12 = *(undefined8 *)(lVar24 + 0x1d0);
          *(____u8 *)(lVar24 + 0x1d0) = dest;
          *(undefined8 *)dest = uVar12;
          return;
        }
        if (*(____u8 *)(lVar24 + 0x1e0) <= dest) {
          uVar12 = *(undefined8 *)(lVar24 + 0x1c0);
          *(____u8 *)(lVar24 + 0x1c0) = dest;
          *(undefined8 *)dest = uVar12;
          return;
        }
      }
    }
    if (sqlite3Config != 0) {
      iVar7 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar7;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x010896e4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(dest);
    return;
  }
  lVar22 = (long)*(short *)((long)puVar25 + 0x36);
LAB_0108972c:
  puVar8 = (undefined8 *)(uVar14 + lVar22 * 0x10);
  puVar25[1] = uVar14;
  *puVar8 = dest;
  puVar8[1] = 0;
  *(char *)((long)puVar8 + 0xb) = cVar26;
  if ((int)param_5 == 0) {
    *(char *)((long)puVar8 + 9) = cVar13;
    *(char *)(puVar8 + 1) = local_64;
    *(undefined1 *)((long)puVar8 + 10) = local_6c;
  }
  else {
    uVar9 = strlen(dest);
    uVar14 = uVar9 & 0x3fffffff;
    puVar1 = dest + uVar14 + 1;
    memcpyFast(dest + uVar14 + 1,param_4,uVar16);
    puVar1[uVar16] = 0;
    bVar18 = dest[uVar14 + 1];
    if ((char)sqlite3CtypeMap[bVar18] < '\0') {
      uVar16 = 0;
      bVar3 = 0x5d;
      if (bVar18 != 0x5b) {
        bVar3 = bVar18;
      }
      uVar14 = 1;
      while( true ) {
        bVar18 = puVar1[(int)uVar14];
        if ((puVar1[(int)uVar14] == bVar3) &&
           (uVar14 = (long)(int)uVar14 + 1, bVar18 = bVar3, puVar1[uVar14] != bVar3)) break;
        puVar1[uVar16] = bVar18;
        uVar16 = uVar16 + 1;
        uVar14 = (ulong)((int)uVar14 + 1);
      }
      puVar1[uVar16 & 0xffffffff] = 0;
    }
    uVar6 = sqlite3AffinityType(puVar1,puVar8);
    *(undefined1 *)((long)puVar8 + 9) = uVar6;
    *(ushort *)((long)puVar8 + 0xe) = *(ushort *)((long)puVar8 + 0xe) | 4;
  }
  sVar4 = *(short *)((long)puVar25 + 0x36);
  sVar5 = *(short *)(puVar25 + 7);
  *(undefined4 *)(param_1 + 0xd) = 0;
  *(short *)((long)puVar25 + 0x36) = sVar4 + 1;
  *(short *)(puVar25 + 7) = sVar5 + 1;
  return;
LAB_0108942c:
  param_5 = 0;
  goto LAB_01089430;
}

