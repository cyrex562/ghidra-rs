
void sqlite3AddColumn(long *param_1,void *param_2,undefined8 param_3,void *param_4,ulong param_5)

{
  byte bVar1;
  short sVar2;
  undefined8 *puVar3;
  long lVar4;
  long *plVar5;
  uint uVar6;
  void *pvVar7;
  undefined1 uVar8;
  int iVar9;
  ulong uVar10;
  byte *pbVar11;
  undefined8 *puVar12;
  size_t sVar13;
  byte *pbVar14;
  long lVar15;
  byte *pbVar16;
  undefined *puVar17;
  long *plVar18;
  char *pcVar19;
  undefined **ppuVar20;
  int iVar21;
  uint uVar22;
  ulong uVar23;
  ulong uVar24;
  ulong uVar25;
  char cVar26;
  void *local_68;
  char local_5b;
  char local_5a;
  char local_59;
  void *local_58;
  undefined8 local_50;
  void *local_48;
  undefined8 uStack_40;
  
  puVar3 = (undefined8 *)param_1[0x27];
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  lVar4 = *param_1;
  local_58 = param_4;
  local_50 = param_5;
  local_48 = param_2;
  uStack_40 = param_3;
  if (*(int *)(lVar4 + 0x90) <= (int)*(short *)((long)puVar3 + 0x36)) {
    sqlite3ErrorMsg(param_1,"too many columns on %s",*puVar3);
    return;
  }
  uStack_40._0_4_ = (uint)param_3;
  local_50._0_4_ = (uint)param_5;
  uVar22 = (uint)local_50;
  param_5 = param_5 & 0xffffffff;
  uVar6 = (uint)uStack_40;
  if (*(byte *)((long)param_1 + 0x10c) < 2) {
    sqlite3DequoteToken(&local_48);
    uVar6 = (uint)uStack_40;
  }
  if (uVar22 < 0x10) {
LAB_00433766:
    uVar22 = (uint)param_5;
    if (2 < uVar22) {
LAB_00433a70:
      uVar10 = local_50 >> 0x20;
      local_50 = CONCAT44((int)uVar10,uVar22);
      uVar24 = 0;
      ppuVar20 = &sqlite3StdType;
      local_58 = param_4;
      sqlite3DequoteToken(&local_58);
      pvVar7 = local_58;
      uVar10 = local_50 & 0xffffffff;
      local_68 = local_58;
      do {
        if ((uint)(byte)(&sqlite3StdTypeLen)[uVar24] == (uint)uVar10) {
          puVar17 = ppuVar20[uVar24];
          uVar23 = uVar24 & 0xffffffff;
          uVar25 = uVar24;
          if (pvVar7 == (void *)0x0) {
            while( true ) {
              iVar21 = (int)uVar23;
              if (puVar17 == (undefined *)0x0) goto LAB_00433c73;
              uVar24 = uVar25 + 1;
              if (uVar24 == 6) goto LAB_00433abb;
              if ((uint)uVar10 != (uint)(byte)(&DAT_004bf96e)[uVar25]) break;
              puVar17 = ppuVar20[uVar24];
              uVar23 = uVar24 & 0xffffffff;
              uVar25 = uVar24;
            }
          }
          else {
            while( true ) {
              iVar21 = (int)uVar23;
              if ((puVar17 != (undefined *)0x0) &&
                 (iVar9 = sqlite3_strnicmp_part_0(pvVar7,puVar17,uVar10 & 0xffffffff), iVar9 == 0))
              goto LAB_00433c73;
              uVar24 = uVar25 + 1;
              if (uVar24 == 6) goto LAB_00433abb;
              if ((uint)uVar10 != (uint)(byte)(&DAT_004bf96e)[uVar25]) break;
              puVar17 = ppuVar20[uVar24];
              uVar23 = uVar24 & 0xffffffff;
              uVar25 = uVar24;
            }
          }
        }
        uVar24 = uVar24 + 1;
      } while (uVar24 != 6);
LAB_00433abb:
      local_5a = 'A';
      uVar22 = (uint)uVar10;
      local_59 = '\x01';
      local_5b = '\0';
      lVar15 = ((uVar10 & 0xffffffff) + (ulong)uVar6 + 2) - (ulong)(uVar22 == 0);
      goto LAB_00433797;
    }
  }
  else {
    param_5 = (ulong)(uVar22 - 6);
    pbVar16 = &DAT_004b7386;
    pbVar14 = (byte *)(param_5 + (long)param_4);
    pbVar11 = pbVar14 + 6;
    do {
      if ((*pbVar14 == 0) || (sqlite3UpperToLower[*pbVar14] != sqlite3UpperToLower[*pbVar16])) {
        if (sqlite3UpperToLower[*pbVar14] != sqlite3UpperToLower[*pbVar16]) goto LAB_00433a70;
        break;
      }
      pbVar14 = pbVar14 + 1;
      pbVar16 = pbVar16 + 1;
    } while (pbVar11 != pbVar14);
    pbVar11 = (byte *)((ulong)(uVar22 - 7) + (long)param_4);
    do {
      uVar22 = (uint)param_5;
      if ((sqlite3CtypeMap[*pbVar11] & 1) == 0) {
        if (uVar22 < 9) goto LAB_00433766;
        param_5 = (ulong)(uVar22 - 9);
        pbVar11 = (byte *)(param_5 + (long)param_4);
        if (pbVar11 == (byte *)0x0) goto LAB_00433a70;
        pbVar14 = pbVar11 + 9;
        pcVar19 = "generated";
        goto LAB_00433960;
      }
      pbVar11 = pbVar11 + -1;
      param_5 = (ulong)(uVar22 - 1);
    } while (uVar22 - 1 != 0);
    param_5 = 0;
  }
LAB_00433770:
  uVar22 = (uint)param_5;
  uVar10 = (ulong)(uVar22 != 0);
  goto LAB_0043377b;
LAB_00433c73:
  local_5b = (char)uVar25 + '\x01';
  local_5a = *(char *)((long)&sqlite3StdTypeAffinity + (long)iVar21);
  lVar15 = (ulong)uVar6 + 1;
  uVar22 = 0;
  local_59 = (local_5a < 'C') * '\x04' + '\x01';
  goto LAB_00433797;
  while( true ) {
    pbVar11 = pbVar11 + 1;
    pcVar19 = pcVar19 + 1;
    if (pbVar14 == pbVar11) break;
LAB_00433960:
    if ((*pbVar11 == 0) || (sqlite3UpperToLower[*pbVar11] != sqlite3UpperToLower[(byte)*pcVar19])) {
      if (sqlite3UpperToLower[*pbVar11] != sqlite3UpperToLower[(byte)*pcVar19]) goto LAB_00433a70;
      break;
    }
  }
  if (uVar22 - 9 != 0) {
    pbVar11 = (byte *)((ulong)(uVar22 - 10) + (long)param_4);
    do {
      if ((sqlite3CtypeMap[*pbVar11] & 1) == 0) goto LAB_00433766;
      pbVar11 = pbVar11 + -1;
      uVar22 = (int)param_5 - 1;
      param_5 = (ulong)uVar22;
    } while (uVar22 != 0);
    goto LAB_00433770;
  }
  uVar10 = 0;
  param_5 = 0;
  uVar22 = 0;
LAB_0043377b:
  local_5a = 'A';
  local_59 = '\x01';
  local_5b = '\0';
  lVar15 = param_5 + 1 + (ulong)uVar6 + uVar10;
  local_68 = param_4;
LAB_00433797:
  pbVar11 = (byte *)sqlite3DbMallocRawNN(lVar4,lVar15);
  if (pbVar11 != (byte *)0x0) {
    if (((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) &&
       (puVar12 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x20), puVar12 != (undefined8 *)0x0)) {
      lVar15 = param_1[0x31];
      *puVar12 = pbVar11;
      uStack_40 = CONCAT44(uStack_40._4_4_,uVar6);
      puVar12[3] = lVar15;
      puVar12[1] = local_48;
      puVar12[2] = uStack_40;
      param_1[0x31] = (long)puVar12;
    }
    memcpy(pbVar11,local_48,(ulong)uVar6);
    pbVar11[uVar6] = 0;
    sqlite3Dequote(pbVar11);
    bVar1 = *pbVar11;
    if (bVar1 == 0) {
      cVar26 = '\0';
    }
    else {
      cVar26 = '\0';
      pbVar14 = pbVar11;
      do {
        pbVar14 = pbVar14 + 1;
        cVar26 = cVar26 + sqlite3UpperToLower[bVar1];
        bVar1 = *pbVar14;
      } while (bVar1 != 0);
    }
    sVar2 = *(short *)((long)puVar3 + 0x36);
    plVar5 = (long *)puVar3[1];
    if (0 < sVar2) {
      plVar18 = plVar5;
      do {
        if (*(char *)((long)plVar18 + 0xb) == cVar26) {
          lVar15 = 0;
          do {
            bVar1 = pbVar11[lVar15];
            if (bVar1 == *(byte *)(*plVar18 + lVar15)) {
              if (bVar1 == 0) {
                sqlite3ErrorMsg(param_1,"duplicate column name: %s",pbVar11);
                sqlite3DbFreeNN(lVar4,pbVar11);
                return;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*(byte *)(*plVar18 + lVar15)]
                    ) break;
            lVar15 = lVar15 + 1;
          } while( true );
        }
        plVar18 = plVar18 + 2;
      } while (plVar5 + (ulong)((int)sVar2 - 1) * 2 + 2 != plVar18);
    }
    lVar15 = sqlite3DbRealloc(lVar4,plVar5,((long)sVar2 + 1) * 0x10);
    if (lVar15 != 0) {
      puVar3[1] = lVar15;
      puVar12 = (undefined8 *)(lVar15 + (long)*(short *)((long)puVar3 + 0x36) * 0x10);
      puVar12[1] = 0;
      *puVar12 = pbVar11;
      *(char *)((long)puVar12 + 0xb) = cVar26;
      if (uVar22 == 0) {
        *(char *)((long)puVar12 + 9) = local_5a;
        *(byte *)(puVar12 + 1) = *(byte *)(puVar12 + 1) & 0xf | local_5b << 4;
        *(char *)((long)puVar12 + 10) = local_59;
      }
      else {
        sVar13 = strlen((char *)pbVar11);
        pbVar11 = pbVar11 + (ulong)((uint)sVar13 & 0x3fffffff) + 1;
        memcpy(pbVar11,local_68,(ulong)uVar22);
        pbVar11[uVar22] = 0;
        sqlite3Dequote(pbVar11);
        uVar8 = sqlite3AffinityType();
        *(ushort *)((long)puVar12 + 0xe) = *(ushort *)((long)puVar12 + 0xe) | 4;
        *(undefined1 *)((long)puVar12 + 9) = uVar8;
      }
      *(uint *)((long)puVar3 + 0x36) =
           CONCAT22((short)((uint)*(undefined4 *)((long)puVar3 + 0x36) >> 0x10) + 1,
                    (short)*(undefined4 *)((long)puVar3 + 0x36) + 1);
      *(undefined4 *)(param_1 + 0xd) = 0;
      return;
    }
    sqlite3DbFreeNN(lVar4,pbVar11);
  }
  return;
}

