
ulong sqlite3BtreeDelete(char *param_1,ulong param_2)

{
  char cVar1;
  ushort uVar2;
  ushort uVar3;
  undefined4 uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  undefined1 *puVar10;
  bool bVar11;
  byte bVar12;
  char cVar13;
  ushort uVar14;
  int iVar15;
  uint uVar16;
  ulong uVar17;
  ulong uVar18;
  long lVar19;
  long in_FS_OFFSET;
  uint local_5c;
  undefined1 local_58 [16];
  uint local_48;
  ushort local_44;
  undefined2 local_42;
  long local_40;
  
  lVar19 = *(long *)(param_1 + 8);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar5 = *(long *)(lVar19 + 8);
  if ((*param_1 == '\x03') &&
     ((uVar17 = btreeRestoreCursorPosition(param_1), (int)uVar17 != 0 ||
      (param_2 = param_2 & 0xffffffff, *param_1 != '\0')))) goto LAB_0045b640;
  lVar6 = *(long *)(param_1 + 0x88);
  cVar1 = param_1[0x54];
  uVar2 = *(ushort *)(param_1 + 0x56);
  lVar7 = *(long *)(lVar6 + 0x50);
  uVar14 = *(ushort *)(lVar6 + 0x1a);
  uVar3 = *(ushort *)(*(long *)(lVar6 + 0x60) + (long)(int)((uint)uVar2 * 2));
  if (*(int *)(lVar6 + 0x14) < 0) {
    iVar15 = btreeComputeFreeSpace();
    param_2 = param_2 & 0xffffffff;
    if (iVar15 == 0) goto LAB_0045b47f;
    goto LAB_0045b6da;
  }
LAB_0045b47f:
  lVar7 = lVar7 + (ulong)((uVar3 << 8 | uVar3 >> 8) & uVar14);
  if ((param_2 & 2) == 0) {
LAB_0045b4f8:
    bVar12 = param_1[1];
    if (*(char *)(lVar6 + 8) == '\0') {
      bVar12 = bVar12 & 0xf1;
      param_1[1] = bVar12;
      param_1[0x46] = '\0';
      param_1[0x47] = '\0';
      if (((*param_1 != '\0') || (*(short *)(param_1 + 0x56) == 0)) ||
         (*(char *)(*(long *)(param_1 + 0x88) + 8) == '\0')) {
        uVar17 = btreePrevious_constprop_0(param_1);
        if ((int)uVar17 != 0) goto LAB_0045b640;
        bVar11 = false;
        bVar12 = param_1[1];
        goto LAB_0045b510;
      }
      *(short *)(param_1 + 0x56) = *(short *)(param_1 + 0x56) + -1;
    }
    bVar11 = false;
  }
  else {
    if (*(char *)(lVar6 + 8) == '\0') {
LAB_0045b4e8:
      uVar17 = saveCursorKey();
      if ((int)uVar17 != 0) goto LAB_0045b640;
      goto LAB_0045b4f8;
    }
    iVar15 = *(int *)(lVar6 + 0x14);
    uVar14 = cellSizePtr(lVar6,lVar7);
    if (((int)((uint)(*(int *)(lVar5 + 0x38) * 2) / 3) <= (int)(iVar15 + 1 + (uint)uVar14)) ||
       (*(short *)(lVar6 + 0x18) == 1)) goto LAB_0045b4e8;
    bVar11 = true;
    bVar12 = param_1[1];
  }
LAB_0045b510:
  if ((bVar12 & 0x20) == 0) {
    lVar8 = *(long *)(param_1 + 0x80);
  }
  else {
    uVar17 = saveAllCursors_isra_0
                       (*(undefined8 *)(lVar5 + 0x10),*(undefined4 *)(param_1 + 0x50),param_1);
    if ((int)uVar17 != 0) goto LAB_0045b640;
    lVar8 = *(long *)(param_1 + 0x80);
  }
  if ((lVar8 == 0) && (*(char *)(lVar19 + 0x13) != '\0')) {
    lVar8 = *(long *)(param_1 + 0x30);
    iVar15 = *(int *)(param_1 + 0x50);
    *(undefined1 *)(lVar19 + 0x13) = 0;
    for (puVar10 = *(undefined1 **)(*(long *)(lVar19 + 8) + 0x10); puVar10 != (undefined1 *)0x0;
        puVar10 = *(undefined1 **)(puVar10 + 0x28)) {
      if ((((puVar10[1] & 0x10) != 0) &&
          (*(undefined1 *)(lVar19 + 0x13) = 1, iVar15 == *(int *)(puVar10 + 0x50))) &&
         (lVar8 == *(long *)(puVar10 + 0x30))) {
        *puVar10 = 1;
      }
    }
  }
  uVar17 = sqlite3PagerWrite(*(undefined8 *)(lVar6 + 0x70));
  if ((int)uVar17 != 0) goto LAB_0045b640;
  (**(code **)(lVar6 + 0x80))(lVar6,lVar7,local_58);
  if (local_44 == local_48) {
    local_5c = 0;
  }
  else {
    uVar17 = clearCellOverflow_isra_0
                       (*(undefined8 *)(lVar6 + 0x48),*(undefined8 *)(lVar6 + 0x58),lVar7,local_48,
                        (uint)local_44,local_42);
    local_5c = (uint)uVar17;
    if (local_5c != 0) goto LAB_0045b640;
  }
  dropCell_part_0(lVar6,uVar2,local_42,&local_5c);
  uVar17 = (ulong)local_5c;
  if (local_5c != 0) goto LAB_0045b640;
  if (*(char *)(lVar6 + 8) == '\0') {
    lVar19 = *(long *)(param_1 + 0x88);
    if ((-1 < *(int *)(lVar19 + 0x14)) || (iVar15 = btreeComputeFreeSpace(lVar19), iVar15 == 0)) {
      if ((int)cVar1 < param_1[0x54] + -1) {
        uVar4 = *(undefined4 *)(*(long *)(param_1 + (long)(cVar1 + 1) * 8 + 0x90) + 4);
      }
      else {
        uVar4 = *(undefined4 *)(*(long *)(param_1 + 0x88) + 4);
      }
      uVar14 = *(ushort *)
                (*(long *)(lVar19 + 0x60) + (long)(int)((uint)*(ushort *)(lVar19 + 0x18) * 2 + -2));
      uVar18 = (ulong)((uVar14 << 8 | uVar14 >> 8) & *(ushort *)(lVar19 + 0x1a)) +
               *(long *)(lVar19 + 0x50);
      if (*(long *)(lVar19 + 0x50) + 4U <= uVar18) {
        uVar14 = (**(code **)(lVar19 + 0x78))(lVar19,uVar18);
        uVar9 = *(undefined8 *)(lVar5 + 0x88);
        uVar17 = sqlite3PagerWrite(*(undefined8 *)(lVar19 + 0x70));
        local_5c = (uint)uVar17;
        if (local_5c != 0) goto LAB_0045b640;
        insertCell(lVar6,uVar2,uVar18 - 4,uVar14 + 4,uVar9,uVar4,&local_5c);
        uVar17 = (ulong)local_5c;
        if (local_5c != 0) goto LAB_0045b640;
        dropCell_part_0(lVar19,*(ushort *)(lVar19 + 0x18) - 1,uVar14,&local_5c);
        uVar17 = (ulong)local_5c;
        if (local_5c != 0) goto LAB_0045b640;
        goto LAB_0045b84e;
      }
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12495,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    }
LAB_0045b6da:
    uVar17 = 0xb;
  }
  else {
LAB_0045b84e:
    uVar17 = balance(param_1);
    local_5c = (uint)uVar17;
    if (local_5c == 0) {
      if (cVar1 < param_1[0x54]) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + 0x88) + 0x70));
        cVar13 = param_1[0x54] + -1;
        param_1[0x54] = cVar13;
        do {
          lVar19 = (long)cVar13;
          do {
            lVar5 = *(long *)(param_1 + lVar19 * 8 + 0x90);
            cVar13 = (char)lVar19;
            if (cVar13 <= cVar1) {
              *(long *)(param_1 + 0x88) = lVar5;
              uVar17 = balance(param_1);
              local_5c = (uint)uVar17;
              if (local_5c == 0) goto LAB_0045b871;
              goto LAB_0045b640;
            }
            lVar19 = lVar19 + -1;
            param_1[0x54] = cVar13 + -1;
          } while (lVar5 == 0);
          sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar5 + 0x70));
          cVar13 = param_1[0x54];
        } while( true );
      }
LAB_0045b871:
      if (bVar11) {
        *param_1 = '\x02';
        uVar14 = *(ushort *)(lVar6 + 0x18);
        if (uVar2 < uVar14) {
          param_1[4] = '\x01';
          param_1[5] = '\0';
          param_1[6] = '\0';
          param_1[7] = '\0';
          uVar17 = (ulong)local_5c;
        }
        else {
          param_1[4] = -1;
          param_1[5] = -1;
          param_1[6] = -1;
          param_1[7] = -1;
          *(ushort *)(param_1 + 0x56) = uVar14 - 1;
          uVar17 = (ulong)local_5c;
        }
      }
      else {
        uVar16 = moveToRoot(param_1);
        if ((param_2 & 2) != 0) {
          if (-1 < param_1[0x54]) {
            lVar19 = 0;
            if (param_1[0x54] != '\0') {
              do {
                lVar5 = lVar19 * 8;
                lVar19 = lVar19 + 1;
                sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + lVar5 + 0x90) + 0x70));
              } while ((int)lVar19 < (int)param_1[0x54]);
            }
            sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(param_1 + 0x88) + 0x70));
            param_1[0x54] = -1;
          }
          *param_1 = '\x03';
        }
        uVar17 = 0;
        if (uVar16 != 0x10) {
          uVar17 = (ulong)uVar16;
        }
      }
    }
  }
LAB_0045b640:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar17;
}

