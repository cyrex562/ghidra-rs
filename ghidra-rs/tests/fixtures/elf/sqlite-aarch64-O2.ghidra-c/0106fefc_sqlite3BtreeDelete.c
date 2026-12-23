
ulong sqlite3BtreeDelete(char *param_1,uint param_2)

{
  ulong uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  long *plVar5;
  int iVar6;
  undefined4 uVar7;
  undefined1 uVar8;
  undefined1 uVar9;
  byte bVar10;
  byte bVar11;
  byte bVar12;
  char cVar13;
  byte bVar14;
  ushort uVar15;
  byte bVar16;
  uint uVar17;
  bool bVar18;
  uint uVar19;
  uint uVar20;
  ulong uVar21;
  char *pcVar22;
  undefined8 uVar23;
  int iVar24;
  byte *pbVar25;
  undefined1 *puVar26;
  uint uVar27;
  long lVar28;
  code *pcVar29;
  undefined8 uVar30;
  long lVar31;
  long *plVar32;
  long lVar33;
  long lVar34;
  long lVar35;
  undefined1 auStack_80 [16];
  uint local_70;
  ushort local_6c;
  undefined2 local_6a;
  uint local_64;
  
  lVar35 = *(long *)(param_1 + 8);
  lVar33 = *(long *)(lVar35 + 8);
  if (*param_1 == '\x03') {
    uVar21 = btreeRestoreCursorPosition(param_1);
    if ((int)uVar21 != 0) {
      return uVar21;
    }
    if (*param_1 != '\0') {
      return 0;
    }
  }
  plVar32 = (long *)(param_1 + 0x88);
  lVar31 = *plVar32;
  uVar20 = (uint)*(ushort *)(param_1 + 0x56);
  lVar34 = *(long *)(lVar31 + 0x50);
  uVar15 = *(ushort *)(lVar31 + 0x1a);
  puVar26 = (undefined1 *)(*(long *)(lVar31 + 0x60) + (ulong)uVar20 * 2);
  bVar16 = param_1[0x54];
  uVar8 = *puVar26;
  uVar9 = puVar26[1];
  if ((*(int *)(lVar31 + 0x14) < 0) && (iVar24 = btreeComputeFreeSpace(lVar31), iVar24 != 0)) {
    return 0xb;
  }
  lVar34 = lVar34 + (ulong)(CONCAT11(uVar8,uVar9) & uVar15);
  if (((param_2 & 0xff) >> 1 & 1) == 0) {
LAB_010700f0:
    bVar18 = true;
    cVar13 = *(char *)(lVar31 + 8);
  }
  else {
    if (*(char *)(lVar31 + 8) == '\0') {
LAB_010700e4:
      uVar21 = saveCursorKey(param_1);
      if ((int)uVar21 != 0) {
        return uVar21;
      }
      goto LAB_010700f0;
    }
    pbVar25 = (byte *)(lVar34 + (ulong)*(byte *)(lVar31 + 10));
    uVar27 = (uint)*pbVar25;
    if ((char)*pbVar25 < '\0') {
      bVar10 = pbVar25[1];
      uVar19 = bVar10 & 0x7f;
      uVar17 = (uVar27 & 0x7f) << 7;
      uVar27 = uVar19 | uVar17;
      if ((char)bVar10 < '\0') {
        bVar11 = pbVar25[2];
        uVar2 = bVar11 & 0x7f;
        uVar27 = uVar2 | uVar27 << 7;
        if ((char)bVar11 < '\0') {
          bVar12 = pbVar25[3];
          uVar3 = bVar12 & 0x7f;
          uVar27 = uVar3 | uVar27 << 7;
          if ((char)bVar12 < '\0') {
            bVar14 = pbVar25[4];
            uVar4 = bVar14 & 0x7f;
            uVar27 = uVar4 | (uVar3 | (uVar2 | (uVar19 | uVar17 & 0x7ff) << 7) << 7) << 7;
            if ((char)bVar14 < '\0') {
              uVar19 = pbVar25[5] & 0x7f;
              uVar27 = uVar19 | (uVar4 | (uVar3 | (uVar2 | (bVar10 & 0xf) << 7) << 7) << 7) << 7;
              if ((char)pbVar25[5] < '\0') {
                uVar17 = pbVar25[6] & 0x7f;
                uVar27 = uVar17 | (uVar19 | (uVar4 | (uVar3 | (bVar11 & 0xf) << 7) << 7) << 7) << 7;
                if ((char)pbVar25[6] < '\0') {
                  uVar2 = pbVar25[7] & 0x7f;
                  uVar27 = uVar2 | (uVar17 | (uVar19 | (uVar4 | (bVar12 & 0xf) << 7) << 7) << 7) <<
                                   7;
                  if ((char)pbVar25[7] < '\0') {
                    lVar28 = 8;
                    uVar27 = pbVar25[8] & 0x7f |
                             (uVar2 | (uVar17 | (uVar19 | (bVar14 & 0xf) << 7) << 7) << 7) << 7;
                  }
                  else {
                    lVar28 = 7;
                  }
                }
                else {
                  lVar28 = 6;
                }
              }
              else {
                lVar28 = 5;
              }
            }
            else {
              lVar28 = 4;
            }
          }
          else {
            lVar28 = 3;
          }
        }
        else {
          lVar28 = 2;
        }
      }
      else {
        lVar28 = 1;
      }
      pbVar25 = pbVar25 + lVar28;
      if (*(char *)(lVar31 + 1) != '\0') goto LAB_0106ffc4;
LAB_01070050:
      iVar24 = (int)pbVar25 + 1;
    }
    else {
      if (*(char *)(lVar31 + 1) == '\0') goto LAB_01070050;
LAB_0106ffc4:
      uVar21 = 1;
      do {
        uVar1 = uVar21 + 1;
        if (-1 < (char)pbVar25[uVar21]) break;
        bVar18 = uVar21 < 9;
        uVar21 = uVar1;
      } while (bVar18);
      iVar24 = (int)pbVar25 + (int)uVar1;
    }
    if (*(ushort *)(lVar31 + 0xe) < uVar27) {
      uVar15 = *(ushort *)(lVar31 + 0x10);
      uVar27 = uVar27 - uVar15;
      uVar19 = *(int *)(*(long *)(lVar31 + 0x48) + 0x38) - 4;
      uVar17 = 0;
      if (uVar19 != 0) {
        uVar17 = uVar27 / uVar19;
      }
      uVar27 = (uVar27 - uVar17 * uVar19) + (uint)uVar15;
      uVar19 = (uint)uVar15;
      if (uVar27 <= *(ushort *)(lVar31 + 0xe)) {
        uVar19 = uVar27;
      }
      uVar27 = (iVar24 - (int)lVar34) + uVar19 + 4;
    }
    else {
      uVar27 = uVar27 + (iVar24 - (int)lVar34);
      if (uVar27 < 5) {
        uVar27 = 4;
      }
    }
    if (((int)((uint)(*(int *)(lVar33 + 0x38) << 1) / 3) <
         (int)(*(int *)(lVar31 + 0x14) + (uVar27 & 0xffff) + 2)) || (*(short *)(lVar31 + 0x18) == 1)
       ) goto LAB_010700e4;
    bVar18 = false;
    cVar13 = *(char *)(lVar31 + 8);
  }
  if (cVar13 == '\0') {
    param_1[0x46] = '\0';
    param_1[0x47] = '\0';
    param_1[1] = param_1[1] & 0xf1;
    if (((*param_1 == '\0') && (*(short *)(param_1 + 0x56) != 0)) &&
       (*(char *)(*plVar32 + 8) != '\0')) {
      *(short *)(param_1 + 0x56) = *(short *)(param_1 + 0x56) + -1;
    }
    else {
      uVar21 = btreePrevious(param_1);
      if ((int)uVar21 != 0) {
        return uVar21;
      }
    }
  }
  if (((byte)param_1[1] >> 5 & 1) != 0) {
    pcVar22 = *(char **)(lVar33 + 0x10);
    if (pcVar22 == (char *)0x0) {
LAB_0107014c:
      param_1[1] = param_1[1] & 0xdf;
    }
    else {
      iVar24 = *(int *)(param_1 + 0x50);
      do {
        if ((pcVar22 != param_1) && ((iVar24 == 0 || (*(int *)(pcVar22 + 0x50) == iVar24)))) {
          uVar21 = saveCursorsOnList(pcVar22,iVar24,param_1);
          if ((int)uVar21 != 0) {
            return uVar21;
          }
          local_64 = 0;
          goto LAB_01070158;
        }
        pcVar22 = *(char **)(pcVar22 + 0x28);
      } while (pcVar22 != (char *)0x0);
      if (param_1 != (char *)0x0) goto LAB_0107014c;
    }
    local_64 = 0;
  }
LAB_01070158:
  if ((*(long *)(param_1 + 0x80) == 0) && (*(char *)(lVar35 + 0x13) != '\0')) {
    iVar24 = *(int *)(param_1 + 0x50);
    lVar28 = *(long *)(param_1 + 0x30);
    *(undefined1 *)(lVar35 + 0x13) = 0;
    for (puVar26 = *(undefined1 **)(*(long *)(lVar35 + 8) + 0x10); puVar26 != (undefined1 *)0x0;
        puVar26 = *(undefined1 **)(puVar26 + 0x28)) {
      if (((((byte)puVar26[1] >> 4 & 1) != 0) &&
          (iVar6 = *(int *)(puVar26 + 0x50), *(undefined1 *)(lVar35 + 0x13) = 1, iVar6 == iVar24))
         && (*(long *)(puVar26 + 0x30) == lVar28)) {
        *puVar26 = 1;
      }
    }
  }
  lVar35 = *(long *)(lVar31 + 0x70);
  lVar28 = *(long *)(lVar35 + 0x28);
  if (((*(ushort *)(lVar35 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar28 + 0x20) < *(uint *)(lVar35 + 0x30))) {
    if (*(uint *)(lVar28 + 0x30) != 0) {
      return (ulong)*(uint *)(lVar28 + 0x30);
    }
    if (*(uint *)(lVar28 + 0xc0) < *(uint *)(lVar28 + 0xb8)) {
      uVar21 = pagerWriteLargeSector();
      iVar24 = (int)uVar21;
    }
    else {
      uVar21 = pager_write(lVar35);
      iVar24 = (int)uVar21;
    }
  }
  else {
    if (*(int *)(lVar28 + 0x80) == 0) goto LAB_01070278;
    uVar21 = subjournalPageIfRequired(lVar35);
    iVar24 = (int)uVar21;
  }
  if (iVar24 != 0) {
    return uVar21;
  }
LAB_01070278:
  (**(code **)(lVar31 + 0x80))(lVar31,lVar34,auStack_80);
  if (local_70 == local_6c) {
    local_64 = 0;
  }
  else {
    local_64 = clearCellOverflow(lVar31,lVar34,auStack_80);
  }
  dropCell(lVar31,uVar20,local_6a,&local_64);
  if (local_64 != 0) {
    return (ulong)local_64;
  }
  uVar27 = (uint)bVar16;
  if (*(char *)(lVar31 + 8) == '\0') {
    lVar35 = *plVar32;
    if ((*(int *)(lVar35 + 0x14) < 0) && (uVar21 = btreeComputeFreeSpace(lVar35), (int)uVar21 != 0))
    {
      return uVar21;
    }
    lVar34 = *(long *)(lVar35 + 0x60) + (ulong)*(ushort *)(lVar35 + 0x18) * 2;
    uVar21 = (ulong)(CONCAT11(*(undefined1 *)(lVar34 + -2),*(undefined1 *)(lVar34 + -1)) &
                    *(ushort *)(lVar35 + 0x1a));
    plVar5 = (long *)(param_1 + (long)(int)uVar27 * 8 + 0x98);
    if (param_1[0x54] + -1 <= (int)(uint)bVar16) {
      plVar5 = plVar32;
    }
    if (uVar21 < 4) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12495,&DAT_01004379);
      return 0xb;
    }
    uVar7 = *(undefined4 *)(*plVar5 + 4);
    lVar34 = *(long *)(lVar35 + 0x50) + uVar21;
    uVar19 = (**(code **)(lVar35 + 0x78))(lVar35,lVar34);
    uVar23 = *(undefined8 *)(lVar33 + 0x88);
    local_64 = sqlite3PagerWrite(*(undefined8 *)(lVar35 + 0x70));
    if (local_64 == 0) {
      insertCell(lVar31,uVar20,lVar34 + -4,(uVar19 & 0xffff) + 4,uVar23,uVar7,&local_64);
    }
    dropCell(lVar35,*(ushort *)(lVar35 + 0x18) - 1,uVar19 & 0xffff,&local_64);
    if (local_64 != 0) {
      return (ulong)local_64;
    }
  }
  uVar21 = balance(param_1);
  if ((int)uVar21 == 0) {
    if ((int)uVar27 < (int)param_1[0x54]) {
      releasePageNotNull(*(undefined8 *)(param_1 + 0x88));
      iVar24 = (int)(char)(param_1[0x54] + -1);
      param_1[0x54] = param_1[0x54] + -1;
      if ((int)uVar27 < iVar24) {
        do {
          param_1[0x54] = (char)iVar24 + -1;
          if (*(long *)(param_1 + (long)(char)iVar24 * 8 + 0x90) != 0) {
            lVar33 = *(long *)(*(long *)(param_1 + (long)(char)iVar24 * 8 + 0x90) + 0x70);
            if ((*(ushort *)(lVar33 + 0x34) >> 5 & 1) == 0) {
              sqlite3PcacheRelease();
            }
            else {
              lVar35 = *(long *)(lVar33 + 0x28);
              iVar24 = *(int *)(lVar33 + 0x30);
              uVar23 = *(undefined8 *)(lVar33 + 8);
              lVar34 = *(long *)(lVar35 + 0xc0);
              plVar32 = *(long **)(lVar35 + 0x48);
              lVar28 = *plVar32;
              uVar30 = *(undefined8 *)(lVar35 + 0xa8);
              *(int *)(lVar35 + 0x98) = *(int *)(lVar35 + 0x98) + -1;
              pcVar29 = *(code **)(lVar28 + 0x90);
              *(long *)(lVar35 + 0xa8) = lVar33;
              *(undefined8 *)(lVar33 + 0x20) = uVar30;
              (*pcVar29)(plVar32,lVar34 * (ulong)(iVar24 - 1),uVar23);
            }
          }
          iVar24 = (int)param_1[0x54];
        } while ((int)(uint)bVar16 < iVar24);
      }
      *(undefined8 *)(param_1 + 0x88) = *(undefined8 *)(param_1 + (long)iVar24 * 8 + 0x90);
      uVar21 = balance(param_1);
      if ((int)uVar21 != 0) {
        return uVar21;
      }
    }
    if (bVar18) {
      uVar20 = moveToRoot(param_1);
      if (((param_2 & 0xff) >> 1 & 1) != 0) {
        btreeReleaseAllCursorPages(param_1);
        *param_1 = '\x03';
      }
      uVar27 = 0;
      if (uVar20 != 0x10) {
        uVar27 = uVar20;
      }
      uVar21 = (ulong)uVar27;
    }
    else {
      uVar15 = *(ushort *)(lVar31 + 0x18);
      uVar21 = 0;
      *param_1 = '\x02';
      if (uVar20 < uVar15) {
        param_1[4] = '\x01';
        param_1[5] = '\0';
        param_1[6] = '\0';
        param_1[7] = '\0';
      }
      else {
        param_1[4] = -1;
        param_1[5] = -1;
        param_1[6] = -1;
        param_1[7] = -1;
        *(ushort *)(param_1 + 0x56) = uVar15 - 1;
      }
    }
  }
  return uVar21;
}

