
undefined8
sqlite3_table_column_metadata
          (long param_1,undefined8 param_2,undefined8 param_3,byte *param_4,long *param_5,
          undefined8 *param_6,uint *param_7,uint *param_8,uint *param_9)

{
  byte bVar1;
  ushort uVar2;
  short sVar3;
  int iVar4;
  int iVar5;
  undefined8 uVar6;
  usize uVar7;
  uint uVar8;
  ulong uVar9;
  uint uVar10;
  long lVar11;
  uint uVar12;
  bool bVar13;
  ulong uVar14;
  byte *pbVar15;
  undefined8 *puVar16;
  c_char *pcVar17;
  byte *pbVar18;
  c_char *pcVar19;
  undefined8 *puVar20;
  char *pcVar21;
  long lVar22;
  undefined8 *local_68;
  
  uVar9 = (ulong)*(uint *)(param_1 + 0x28);
  lVar11 = *(long *)(param_1 + 0x20);
  local_68 = (undefined8 *)0x0;
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    puVar20 = (undefined8 *)(lVar11 + 8);
    uVar14 = uVar9;
    do {
      puVar16 = (undefined8 *)*puVar20;
      if (puVar16 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar16[1] + 8) = *puVar16;
      }
      uVar14 = uVar14 - 1;
      puVar20 = puVar20 + 4;
    } while (uVar14 != 0);
  }
  lVar11 = *(long *)(lVar11 + 0x18);
  uVar10 = *(uint *)(param_1 + 0x2c);
  *(undefined1 *)(param_1 + 0x60) = *(undefined1 *)(lVar11 + 0x71);
  if ((*(byte *)(lVar11 + 0x72) & 1) == 0) {
    iVar4 = sqlite3InitOne(param_1,0,&local_68,0);
    if (iVar4 == 0) {
      uVar9 = (ulong)*(uint *)(param_1 + 0x28);
      goto LAB_01048234;
    }
    pcVar21 = (char *)0x0;
    pcVar17 = (c_char *)0x0;
    uVar8 = 0;
    uVar10 = 0;
    uVar12 = 0;
    bVar13 = true;
    puVar20 = local_68;
  }
  else {
LAB_01048234:
    if (1 < (int)uVar9) {
      lVar11 = uVar9 * 0x20 + -8;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(param_1 + 0x20) + lVar11) + 0x72) & 1) == 0) &&
           (iVar4 = sqlite3InitOne(param_1,(int)uVar9 + -1,&local_68,0), iVar4 != 0)) {
          bVar13 = true;
          goto joined_r0x01048318;
        }
        lVar11 = lVar11 + -0x20;
        bVar13 = 2 < uVar9;
        uVar9 = uVar9 - 1;
      } while (bVar13);
    }
    if ((uVar10 & 1) == 0) {
      *(uint *)(param_1 + 0x2c) = *(uint *)(param_1 + 0x2c) & 0xfffffffe;
    }
    lVar11 = sqlite3FindTable(param_1,param_3,param_2);
    if ((lVar11 == 0) || (*(char *)(lVar11 + 0x3f) == '\x02')) {
LAB_010482f8:
      bVar13 = false;
      iVar4 = 0;
joined_r0x01048318:
      uVar12 = 0;
      uVar10 = 0;
      uVar8 = 0;
      pcVar17 = (c_char *)0x0;
      pcVar21 = (char *)0x0;
      puVar20 = local_68;
    }
    else {
      if (param_4 == (byte *)0x0) {
LAB_01048638:
        pcVar19 = (c_char *)0x0;
        uVar8 = 0;
        uVar12 = 0;
        uVar10 = 1;
        pcVar21 = "INTEGER";
      }
      else {
        sVar3 = *(short *)(lVar11 + 0x36);
        if (0 < sVar3) {
          lVar22 = 0;
LAB_0104838c:
          pbVar15 = *(byte **)(*(long *)(lVar11 + 8) + lVar22 * 0x10);
          pbVar18 = param_4;
          do {
            bVar1 = *pbVar15;
            if (bVar1 == *pbVar18) {
              if (bVar1 == 0) {
                puVar20 = (undefined8 *)(*(long *)(lVar11 + 8) + lVar22 * 0x10);
                if ((int)lVar22 == (int)sVar3) goto LAB_01048600;
                goto LAB_0104857c;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar18]) goto LAB_010483cc;
            pbVar15 = pbVar15 + 1;
            pbVar18 = pbVar18 + 1;
          } while( true );
        }
        lVar22 = 0;
        puVar20 = (undefined8 *)0x0;
        if (sVar3 == 0) {
LAB_01048600:
          if (*(char *)(lVar11 + 0x30) < '\0') goto LAB_010482f8;
          iVar4 = sqlite3IsRowid(param_4);
          if (iVar4 != 0) {
            sVar3 = *(short *)(lVar11 + 0x34);
            iVar4 = (int)sVar3;
            if ((-1 < sVar3) &&
               (puVar20 = (undefined8 *)(*(long *)(lVar11 + 8) + (long)(int)sVar3 * 0x10),
               puVar20 != (undefined8 *)0x0)) goto LAB_01048580;
            goto LAB_01048638;
          }
          bVar13 = false;
          iVar4 = 0;
          goto joined_r0x01048318;
        }
LAB_0104857c:
        iVar4 = (int)lVar22;
        if (puVar20 == (undefined8 *)0x0) goto LAB_01048638;
LAB_01048580:
        uVar2 = *(ushort *)((long)puVar20 + 0xe);
        if ((uVar2 >> 2 & 1) == 0) {
          if (*(byte *)(puVar20 + 1) >> 4 == 0) {
            pcVar21 = (char *)0x0;
            goto joined_r0x010486a8;
          }
          pcVar21 = (&sqlite3StdType)[(*(byte *)(puVar20 + 1) >> 4) - 1];
          if ((uVar2 >> 9 & 1) == 0) goto LAB_010486ac;
LAB_010485ac:
          pcVar19 = (c_char *)*puVar20;
          uVar7 = strlen(pcVar19);
          pcVar19 = pcVar19 + uVar7;
          if ((uVar2 >> 2 & 1) != 0) {
            uVar7 = strlen(pcVar19 + 1);
            pcVar19 = pcVar19 + uVar7 + 1;
          }
          pcVar19 = pcVar19 + 1;
        }
        else {
          pcVar17 = (c_char *)*puVar20;
          uVar7 = strlen(pcVar17);
          pcVar21 = (char *)(pcVar17 + uVar7 + 1);
joined_r0x010486a8:
          if ((uVar2 >> 9 & 1) != 0) goto LAB_010485ac;
LAB_010486ac:
          pcVar19 = (c_char *)0x0;
        }
        uVar8 = (uint)((*(byte *)(puVar20 + 1) & 0xf) != 0);
        uVar10 = uVar2 & 1;
        if (iVar4 == *(short *)(lVar11 + 0x34)) {
          uVar12 = *(uint *)(lVar11 + 0x30) >> 3 & 1;
        }
        else {
          uVar12 = 0;
        }
      }
      iVar4 = 0;
      pcVar17 = (c_char *)"BINARY";
      if (pcVar19 != (c_char *)0x0) {
        pcVar17 = pcVar19;
      }
      bVar13 = true;
      puVar20 = local_68;
    }
  }
  if (param_5 != (long *)0x0) {
    *param_5 = (long)pcVar21;
  }
  if (param_6 != (undefined8 *)0x0) {
    *param_6 = pcVar17;
  }
  if (param_7 != (uint *)0x0) {
    *param_7 = uVar8;
  }
  if (param_8 != (uint *)0x0) {
    *param_8 = uVar10;
  }
  if (param_9 != (uint *)0x0) {
    *param_9 = uVar12;
  }
  local_68 = puVar20;
  if (!bVar13) {
    if (puVar20 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_01048400:
        if (sqlite3Config != 0) {
          iVar4 = (*DAT_01118580)(puVar20);
          sqlite3Stat = sqlite3Stat - iVar4;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar20);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar20) goto LAB_01048400;
        if (puVar20 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar20 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01048400;
          uVar6 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar20;
          *puVar20 = uVar6;
        }
        else {
          uVar6 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar20;
          *puVar20 = uVar6;
        }
      }
      else {
        measureAllocationSize(param_1,puVar20);
      }
    }
    local_68 = (undefined8 *)sqlite3MPrintf(param_1,"no such table column: %s.%s",param_3,param_4);
    iVar4 = 1;
  }
  pcVar21 = (char *)0x0;
  if (local_68 != (undefined8 *)0x0) {
    pcVar21 = "%s";
  }
  sqlite3ErrorWithMsg(param_1,iVar4,pcVar21);
  puVar20 = local_68;
  if (local_68 == (undefined8 *)0x0) goto LAB_01048530;
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,local_68);
      goto LAB_01048530;
    }
    if (local_68 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= local_68) {
        uVar6 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = local_68;
        *local_68 = uVar6;
        goto LAB_01048530;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= local_68) {
        uVar6 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = local_68;
        *local_68 = uVar6;
        goto LAB_01048530;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar5 = (*DAT_01118580)(local_68);
    sqlite3Stat = sqlite3Stat - iVar5;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar20);
LAB_01048530:
  if ((iVar4 == 0) && (*(char *)(param_1 + 99) == '\0')) {
    uVar6 = 0;
  }
  else {
    uVar6 = apiHandleError(param_1,iVar4);
  }
  return uVar6;
LAB_010483cc:
  lVar22 = lVar22 + 1;
  if (lVar22 == sVar3) goto LAB_01048600;
  goto LAB_0104838c;
}

