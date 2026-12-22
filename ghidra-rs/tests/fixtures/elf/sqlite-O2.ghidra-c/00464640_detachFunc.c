
void detachFunc(long *param_1,undefined8 param_2,long *param_3)

{
  byte bVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  byte *pbVar5;
  long *plVar6;
  long lVar7;
  byte *pbVar8;
  long lVar9;
  byte *pbVar10;
  long *plVar11;
  int iVar12;
  long in_FS_OFFSET;
  undefined1 local_b8 [136];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar9 = *param_3;
  if (lVar9 == 0) {
LAB_004648c9:
    pbVar5 = (byte *)0x4b866d;
    lVar9 = *(long *)(*param_1 + 0x28);
  }
  else {
    if (((~*(ushort *)(lVar9 + 8) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
      pbVar5 = *(byte **)(lVar9 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar9 + 8) & 1) != 0) goto LAB_004648c9;
      pbVar5 = (byte *)valueToText(lVar9,1);
    }
    lVar9 = *(long *)(*param_1 + 0x28);
    if (pbVar5 == (byte *)0x0) {
      pbVar5 = (byte *)0x4b866d;
    }
  }
  iVar2 = *(int *)(lVar9 + 0x28);
  if (0 < iVar2) {
    iVar12 = 0;
    plVar11 = *(long **)(lVar9 + 0x20);
LAB_004646d0:
    lVar3 = plVar11[1];
    if (lVar3 != 0) {
      lVar7 = 0;
      do {
        bVar1 = *(byte *)(*plVar11 + lVar7);
        if (bVar1 == pbVar5[lVar7]) {
          if (bVar1 == 0) {
            if (iVar2 <= iVar12) goto LAB_004647e6;
            if (iVar12 < 2) goto LAB_00464883;
            if ((*(char *)(lVar3 + 0x10) != '\0') || (*(int *)(lVar3 + 0x18) != 0)) {
              sqlite3_snprintf(0x80,local_b8,"database %s is locked",pbVar5);
              goto LAB_00464804;
            }
            plVar6 = *(long **)((*(long **)(lVar9 + 0x20))[7] + 0x40);
            if (plVar6 == (long *)0x0) goto LAB_00464782;
            lVar7 = plVar11[3];
            goto LAB_00464768;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[pbVar5[lVar7]])
        goto LAB_004647d0;
        lVar7 = lVar7 + 1;
      } while( true );
    }
    goto LAB_004647d5;
  }
LAB_004647e6:
  sqlite3_snprintf(0x80,local_b8,"no such database: %s",pbVar5);
LAB_00464804:
  *(undefined4 *)((long)param_1 + 0x24) = 1;
  sqlite3VdbeMemSetStr(*param_1,local_b8,0xffffffffffffffff,1,0xffffffffffffffff);
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004648ef:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
LAB_004647d0:
  if (iVar12 == 0) {
    pbVar8 = &DAT_004b709e;
    pbVar10 = pbVar5;
    do {
      bVar1 = *pbVar8;
      if (bVar1 == *pbVar10) {
        if (bVar1 == 0) goto LAB_00464883;
      }
      else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar10]) break;
      pbVar8 = pbVar8 + 1;
      pbVar10 = pbVar10 + 1;
    } while( true );
  }
LAB_004647d5:
  iVar12 = iVar12 + 1;
  plVar11 = plVar11 + 4;
  if (iVar12 == iVar2) goto LAB_004647e6;
  goto LAB_004646d0;
LAB_00464883:
  sqlite3_snprintf(0x80,local_b8,"cannot detach database %s",pbVar5);
  goto LAB_00464804;
  while (plVar6 = (long *)*plVar6, plVar6 != (long *)0x0) {
LAB_00464768:
    lVar4 = plVar6[2];
    if (*(long *)(lVar4 + 0x30) == lVar7) {
      plVar6 = (long *)*plVar6;
      *(undefined8 *)(lVar4 + 0x30) = *(undefined8 *)(lVar4 + 0x28);
      if (plVar6 == (long *)0x0) break;
      goto LAB_00464768;
    }
  }
LAB_00464782:
  sqlite3BtreeClose_isra_0(lVar3);
  plVar11[1] = 0;
  plVar11[3] = 0;
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    sqlite3CollapseDatabaseArray(lVar9);
    return;
  }
  goto LAB_004648ef;
}

