
void sqlite3ColumnsFromExprList(long *param_1,uint *param_2,undefined2 *param_3,undefined8 *param_4)

{
  char cVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  long *plVar5;
  int iVar6;
  ____u8 puVar7;
  u8 uVar8;
  uint uVar9;
  uint *puVar11;
  char *pcVar10;
  long lVar12;
  ulong *puVar13;
  undefined1 *puVar14;
  undefined8 uVar15;
  uint uVar16;
  ulong uVar17;
  byte *pbVar18;
  byte *pbVar19;
  ulong uVar20;
  long lVar21;
  undefined8 *puVar22;
  usize uVar23;
  ____u8 puVar24;
  c_char *s;
  ____u8 local_98;
  ulong local_88;
  ulong local_80;
  long local_78;
  long local_70;
  uint local_64;
  
  lVar21 = *param_1;
  local_80 = 0;
  local_78 = 0;
  local_70 = 0;
  if (param_2 == (uint *)0x0) {
    local_98 = (____u8)0x0;
    *param_3 = 0;
    *param_4 = 0;
LAB_010b2a80:
    local_80 = 0;
    local_78 = 0;
    local_70 = 0;
    if (*(char *)(lVar21 + 99) == '\0') {
      return;
    }
  }
  else {
    uVar16 = *param_2;
    uVar23 = (long)(int)uVar16 << 4;
    if (lVar21 == 0) {
      local_98 = (____u8)sqlite3Malloc(uVar23);
    }
    else {
      local_98 = (____u8)sqlite3DbMallocRawNN(lVar21,uVar23);
    }
    if (local_98 != (____u8)0x0) {
      fastMemset(local_98,0,uVar23);
    }
    *param_4 = local_98;
    uVar9 = uVar16;
    if (0x7ffe < (int)uVar16) {
      uVar9 = 0x7fff;
    }
    *param_3 = (short)uVar9;
    if ((int)uVar16 < 1) goto LAB_010b2a80;
    uVar20 = 0;
    puVar24 = local_98;
    do {
      if (*(char *)(lVar21 + 99) != '\0') {
        local_88 = uVar20;
        break;
      }
      puVar11 = param_2 + uVar20 * 6 + 2;
      s = *(c_char **)(puVar11 + 2);
      if ((s != (c_char *)0x0) && ((*(byte *)((long)puVar11 + 0x11) & 3) == 0)) {
LAB_010b2790:
        lVar12 = 0;
        do {
          uVar16 = (uint)s[lVar12];
          if (uVar16 == (byte)(&DAT_010032e0)[lVar12]) {
            if (uVar16 == 0) goto LAB_010b27f0;
          }
          else if (sqlite3UpperToLower[uVar16] !=
                   sqlite3UpperToLower[(uint)(byte)(&DAT_010032e0)[lVar12]]) goto code_r0x010b27c0;
          lVar12 = lVar12 + 1;
        } while( true );
      }
      while( true ) {
        pcVar10 = *(char **)puVar11;
        if ((*(uint *)(pcVar10 + 4) & 0x41000) == 0) break;
        if ((*(uint *)(pcVar10 + 4) >> 0x12 & 1) == 0) {
          puVar11 = (uint *)(pcVar10 + 0x10);
        }
        else {
          puVar11 = (uint *)(*(long *)(pcVar10 + 0x20) + 8);
        }
      }
      for (; cVar1 = *pcVar10, cVar1 == -0x74; pcVar10 = *(char **)(pcVar10 + 0x18)) {
      }
      if (cVar1 == ';') {
        s = *(c_char **)(pcVar10 + 8);
      }
      else if (((cVar1 == -0x5a) && ((pcVar10[7] & 3U) == 0)) &&
              (lVar12 = *(long *)(pcVar10 + 0x40), lVar12 != 0)) {
        uVar3 = *(ushort *)(pcVar10 + 0x30);
        if (((short)uVar3 < 0) && (uVar3 = *(ushort *)(lVar12 + 0x34), (short)uVar3 < 0)) {
          s = (c_char *)0x1003945;
          goto LAB_010b2790;
        }
        s = *(c_char **)(*(long *)(lVar12 + 8) + (ulong)uVar3 * 0x10);
      }
      if (s != (c_char *)0x0) goto LAB_010b2790;
LAB_010b27f0:
      puVar7 = (____u8)sqlite3MPrintf(lVar21,"column%d",(int)uVar20 + 1);
      local_64 = 0;
      if (puVar7 != (c_char *)0x0) {
LAB_010b2874:
        if (local_70 == 0) {
          puVar13 = &local_80;
          iVar6 = *(int *)((ulong)&local_80 | 4);
        }
        else {
          bVar2 = *puVar7;
          if (bVar2 == 0) {
            uVar16 = 0;
          }
          else {
            uVar16 = 0;
            pbVar18 = puVar7;
            do {
              pbVar18 = pbVar18 + 1;
              uVar17 = (ulong)bVar2;
              bVar2 = *pbVar18;
              uVar16 = (uVar16 + (byte)sqlite3UpperToLower[uVar17]) * -0x61c8864f;
            } while (bVar2 != 0);
          }
          uVar4 = 0;
          if ((uint)local_80 != 0) {
            uVar4 = uVar16 / (uint)local_80;
          }
          puVar13 = (ulong *)(local_70 + (ulong)(uVar16 - uVar4 * (uint)local_80) * 0x10);
          iVar6 = (int)*puVar13;
        }
        if (iVar6 != 0) {
          puVar14 = (undefined1 *)(puVar13 + 1);
LAB_010b28dc:
          puVar14 = *(undefined1 **)puVar14;
          iVar6 = iVar6 + -1;
          pbVar18 = *(byte **)((long)puVar14 + 0x18);
          pbVar19 = puVar7;
          do {
            bVar2 = *pbVar18;
            if (bVar2 == *pbVar19) {
              if (bVar2 == 0) goto LAB_010b292c;
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar19]) goto LAB_010b2920;
            pbVar18 = pbVar18 + 1;
            pbVar19 = pbVar19 + 1;
          } while( true );
        }
LAB_010b2924:
        puVar14 = findElementWithHash_nullElement;
LAB_010b292c:
        if (*(ulong *)((long)puVar14 + 0x10) != 0) goto code_r0x010b2934;
        *(____u8 *)puVar24 = puVar7;
        bVar2 = *puVar7;
        if (bVar2 == 0) {
          uVar8 = 0;
        }
        else {
          uVar8 = 0;
          pbVar18 = puVar7;
          do {
            pbVar18 = pbVar18 + 1;
            uVar17 = (ulong)bVar2;
            bVar2 = *pbVar18;
            uVar8 = sqlite3UpperToLower[uVar17] + uVar8;
          } while (bVar2 != 0);
        }
        puVar24[0xb] = uVar8;
        puVar7 = (____u8)sqlite3HashInsert(&local_80,puVar7,puVar24);
        if (((puVar7 == puVar24) && (*(char *)(lVar21 + 99) == '\0')) &&
           (*(char *)(lVar21 + 100) == '\0')) {
          *(undefined1 *)(lVar21 + 99) = 1;
          if (0 < *(int *)(lVar21 + 0xdc)) {
            *(undefined4 *)(lVar21 + 400) = 1;
          }
          *(undefined2 *)(lVar21 + 0x19c) = 0;
          *(int *)(lVar21 + 0x198) = *(int *)(lVar21 + 0x198) + 1;
          if (*(long *)(lVar21 + 0x158) != 0) {
            *(undefined4 *)(*(long *)(lVar21 + 0x158) + 0x18) = 7;
          }
        }
        goto LAB_010b26d0;
      }
LAB_010b26c0:
      puVar24[0] = 0;
      puVar24[1] = 0;
      puVar24[2] = 0;
      puVar24[3] = 0;
      puVar24[4] = 0;
      puVar24[5] = 0;
      puVar24[6] = 0;
      puVar24[7] = 0;
      puVar24[0xb] = 0;
LAB_010b26d0:
      uVar20 = uVar20 + 1;
      puVar24 = puVar24 + 0x10;
      local_88 = (ulong)uVar9;
    } while (uVar20 != uVar9);
    lVar12 = local_70;
    plVar5 = (long *)local_78;
    local_78 = 0;
    if (local_70 != 0) {
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(local_70);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar12);
    }
    local_70 = 0;
    local_80 = local_80 & 0xffffffff00000000;
    while (plVar5 != (long *)0x0) {
      lVar12 = *plVar5;
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(plVar5);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(plVar5);
      plVar5 = (long *)lVar12;
    }
    local_80 = local_80 & 0xffffffff;
    if (*(char *)(lVar21 + 99) == '\0') {
      return;
    }
    if ((int)local_88 != 0) {
      lVar12 = 0;
      do {
        puVar22 = *(undefined8 **)(local_98 + lVar12);
        if (puVar22 != (undefined8 *)0x0) {
          if (lVar21 == 0) {
LAB_010b2bf0:
            if (sqlite3Config != 0) {
              iVar6 = (*DAT_01118580)(puVar22);
              sqlite3Stat = sqlite3Stat - iVar6;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar22);
          }
          else if (*(long *)(lVar21 + 0x2f8) == 0) {
            if (*(undefined8 **)(lVar21 + 0x1e8) <= puVar22) goto LAB_010b2bf0;
            if (puVar22 < *(undefined8 **)(lVar21 + 0x1d8)) {
              if (puVar22 < *(undefined8 **)(lVar21 + 0x1e0)) goto LAB_010b2bf0;
              uVar15 = *(undefined8 *)(lVar21 + 0x1c0);
              *(undefined8 **)(lVar21 + 0x1c0) = puVar22;
              *puVar22 = uVar15;
            }
            else {
              uVar15 = *(undefined8 *)(lVar21 + 0x1d0);
              *(undefined8 **)(lVar21 + 0x1d0) = puVar22;
              *puVar22 = uVar15;
            }
          }
          else {
            measureAllocationSize(lVar21,puVar22);
          }
        }
        lVar12 = lVar12 + 0x10;
      } while ((local_88 & 0xffffffff) * 0x10 != lVar12);
    }
  }
  if (local_98 == (____u8)0x0) goto LAB_010b2cbc;
  if (lVar21 != 0) {
    if (*(long *)(lVar21 + 0x2f8) != 0) {
      measureAllocationSize(lVar21,local_98);
      goto LAB_010b2cbc;
    }
    if (local_98 < *(____u8 *)(lVar21 + 0x1e8)) {
      if (*(____u8 *)(lVar21 + 0x1d8) <= local_98) {
        uVar15 = *(undefined8 *)(lVar21 + 0x1d0);
        *(____u8 *)(lVar21 + 0x1d0) = local_98;
        *(undefined8 *)local_98 = uVar15;
        goto LAB_010b2cbc;
      }
      if (*(____u8 *)(lVar21 + 0x1e0) <= local_98) {
        uVar15 = *(undefined8 *)(lVar21 + 0x1c0);
        *(____u8 *)(lVar21 + 0x1c0) = local_98;
        *(undefined8 *)local_98 = uVar15;
        goto LAB_010b2cbc;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(local_98);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(local_98);
LAB_010b2cbc:
  *param_4 = 0;
  *param_3 = 0;
  return;
code_r0x010b27c0:
  lVar12 = 0;
  do {
    bVar2 = s[lVar12];
    if (bVar2 == "false"[lVar12]) {
      if (bVar2 == 0) goto LAB_010b27f0;
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)"false"[lVar12]]) {
      uVar23 = strlen(s);
      if (lVar21 == 0) {
        puVar7 = (____u8)sqlite3Malloc(uVar23 + 1);
      }
      else {
        puVar7 = (____u8)sqlite3DbMallocRawNN(lVar21,uVar23 + 1);
      }
      if (puVar7 == (____u8)0x0) {
        local_64 = 0;
        goto LAB_010b26c0;
      }
      memcpyFast(puVar7,s,uVar23 + 1);
      local_64 = 0;
      goto LAB_010b2874;
    }
    lVar12 = lVar12 + 1;
  } while( true );
LAB_010b2920:
  if (iVar6 == 0) goto LAB_010b2924;
  goto LAB_010b28dc;
code_r0x010b2934:
  uVar23 = strlen(puVar7);
  if ((uVar23 & 0x3fffffff) == 0) {
    uVar16 = 0;
  }
  else {
    uVar17 = uVar23 & 0x3fffffff;
    do {
      if (uVar17 < 2) {
        uVar17 = 0;
        break;
      }
      lVar12 = uVar17 - 1;
      uVar17 = uVar17 - 1;
    } while (0xfffffff5 < puVar7[lVar12] - 0x3a);
    uVar16 = (uint)uVar17;
    if (puVar7[uVar17 & 0xffffffff] != 0x3a) {
      uVar16 = (uint)uVar23 & 0x3fffffff;
    }
  }
  local_64 = local_64 + 1;
  puVar7 = (____u8)sqlite3MPrintf(lVar21,"%.*z:%u",uVar16,puVar7);
  if (3 < local_64) {
    sqlite3_randomness(4,&local_64);
  }
  if (puVar7 == (c_char *)0x0) goto LAB_010b26c0;
  goto LAB_010b2874;
}

