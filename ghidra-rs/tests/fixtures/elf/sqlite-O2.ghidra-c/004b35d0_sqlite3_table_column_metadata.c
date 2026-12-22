
undefined8
sqlite3_table_column_metadata
          (long param_1,undefined8 param_2,undefined8 param_3,long param_4,long *param_5,
          undefined8 *param_6,uint *param_7,uint *param_8,uint *param_9)

{
  char cVar1;
  ushort uVar2;
  undefined8 *puVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  size_t sVar10;
  uint uVar11;
  undefined *puVar12;
  char *__s;
  char *pcVar13;
  byte bVar14;
  uint uVar15;
  int iVar16;
  char *pcVar17;
  long *plVar18;
  long in_FS_OFFSET;
  bool bVar19;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_48 = 0;
  if (0 < *(int *)(param_1 + 0x28)) {
    lVar7 = *(long *)(param_1 + 0x20);
    lVar8 = (long)*(int *)(param_1 + 0x28) * 0x20 + lVar7;
    do {
      puVar3 = *(undefined8 **)(lVar7 + 8);
      if (puVar3 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar3[1] + 8) = *puVar3;
      }
      lVar7 = lVar7 + 0x20;
    } while (lVar8 != lVar7);
  }
  iVar4 = sqlite3Init(param_1,&local_48);
  if (iVar4 != 0) {
    bVar14 = 1;
    uVar15 = 0;
    uVar6 = 0;
    uVar11 = 0;
    pcVar13 = (char *)0x0;
    pcVar17 = (char *)0x0;
    goto LAB_004b3685;
  }
  lVar8 = sqlite3FindTable(param_1,param_3,param_2);
  if (lVar8 == 0) {
    uVar15 = 0;
    uVar6 = 0;
    uVar11 = 0;
    pcVar13 = (char *)0x0;
    bVar14 = 1;
    pcVar17 = (char *)0x0;
    goto LAB_004b3685;
  }
  if (*(char *)(lVar8 + 0x3f) == '\x02') {
LAB_004b38bb:
    uVar15 = 0;
    uVar6 = 0;
    uVar11 = 0;
    bVar14 = 1;
    pcVar13 = (char *)0x0;
    pcVar17 = (char *)0x0;
    goto LAB_004b3685;
  }
  if (param_4 != 0) {
    iVar5 = (int)*(short *)(lVar8 + 0x36);
    if (0 < iVar5) {
      plVar18 = *(long **)(lVar8 + 8);
      iVar16 = 0;
LAB_004b37d0:
      lVar7 = 0;
      do {
        bVar14 = *(byte *)(*plVar18 + lVar7);
        if (bVar14 == *(byte *)(param_4 + lVar7)) {
          if (bVar14 == 0) {
            if (iVar16 != iVar5) goto LAB_004b3817;
            goto LAB_004b38b4;
          }
        }
        else if (sqlite3UpperToLower[bVar14] != sqlite3UpperToLower[*(byte *)(param_4 + lVar7)])
        goto LAB_004b38a0;
        lVar7 = lVar7 + 1;
      } while( true );
    }
    if (iVar5 == 0) {
LAB_004b38b4:
      if ((*(byte *)(lVar8 + 0x30) & 0x80) != 0) goto LAB_004b38bb;
      uVar6 = sqlite3IsRowid();
      if (uVar6 == 0) {
        uVar15 = 0;
        uVar11 = 0;
        bVar14 = 1;
        pcVar13 = (char *)0x0;
        pcVar17 = (char *)0x0;
        goto LAB_004b3685;
      }
      iVar16 = (int)*(short *)(lVar8 + 0x34);
      if (iVar16 < 0) {
        uVar15 = 0;
        uVar11 = 0;
        pcVar13 = "BINARY";
        bVar14 = 0;
        pcVar17 = "INTEGER";
        goto LAB_004b3685;
      }
      plVar18 = (long *)((long)*(short *)(lVar8 + 0x34) * 0x10 + *(long *)(lVar8 + 8));
LAB_004b3817:
      if (plVar18 == (long *)0x0) goto LAB_004b38e2;
      uVar2 = *(ushort *)((long)plVar18 + 0xe);
      __s = (char *)*plVar18;
      if ((uVar2 & 4) == 0) {
        uVar11 = (uint)uVar2;
        if (*(byte *)(plVar18 + 1) < 0x10) {
          pcVar17 = (char *)0x0;
          uVar6 = uVar11 & 1;
          if ((uVar2 & 0x200) == 0) goto LAB_004b3a1b;
          cVar1 = *__s;
          bVar14 = *(byte *)(plVar18 + 1);
        }
        else {
          bVar14 = *(byte *)(plVar18 + 1);
          pcVar17 = (&sqlite3StdType)[(int)((bVar14 >> 4) - 1)];
          uVar6 = uVar11 & 1;
          if ((uVar2 & 0x200) == 0) goto LAB_004b3a20;
          cVar1 = *__s;
        }
        uVar6 = uVar11 & 1;
        pcVar13 = __s;
        if (cVar1 != '\0') {
LAB_004b3860:
          do {
            __s = __s + 1;
          } while (*__s != '\0');
          pcVar13 = __s;
          if ((uVar2 & 4) != 0) goto LAB_004b39a2;
        }
      }
      else {
        sVar10 = strlen(__s);
        pcVar17 = __s + sVar10 + 1;
        uVar6 = uVar2 & 1;
        if ((uVar2 & 0x200) == 0) {
LAB_004b3a1b:
          bVar14 = *(byte *)(plVar18 + 1);
LAB_004b3a20:
          uVar11 = (uint)((bVar14 & 0xf) != 0);
          if (iVar16 == *(short *)(lVar8 + 0x34)) {
            pcVar13 = "BINARY";
            bVar14 = 0;
            uVar15 = *(byte *)(lVar8 + 0x30) >> 3 & 1;
          }
          else {
            uVar15 = 0;
            pcVar13 = "BINARY";
            bVar14 = 0;
          }
          goto LAB_004b3685;
        }
        bVar14 = *(byte *)(plVar18 + 1);
        if (*__s != '\0') goto LAB_004b3860;
LAB_004b39a2:
        do {
          pcVar13 = __s + 1;
          if (__s[1] == '\0') break;
          __s = __s + 2;
          pcVar13 = __s;
        } while (*__s != '\0');
      }
      pcVar13 = pcVar13 + 1;
      uVar11 = (uint)((bVar14 & 0xf) != 0);
      if (iVar16 == *(short *)(lVar8 + 0x34)) {
        bVar14 = 0;
        uVar15 = *(byte *)(lVar8 + 0x30) >> 3 & 1;
      }
      else {
        uVar15 = 0;
        bVar14 = 0;
      }
      goto LAB_004b3685;
    }
  }
LAB_004b38e2:
  uVar15 = 0;
  uVar11 = 0;
  bVar14 = 0;
  uVar6 = 1;
  pcVar13 = "BINARY";
  pcVar17 = "INTEGER";
LAB_004b3685:
  if (param_5 != (long *)0x0) {
    *param_5 = (long)pcVar17;
  }
  if (param_6 != (undefined8 *)0x0) {
    *param_6 = pcVar13;
  }
  if (param_7 != (uint *)0x0) {
    *param_7 = uVar11;
  }
  if (param_8 != (uint *)0x0) {
    *param_8 = uVar6;
  }
  if (param_9 != (uint *)0x0) {
    *param_9 = uVar15;
  }
  if ((bool)(iVar4 == 0 & bVar14)) {
    if (local_48 != 0) {
      sqlite3DbFreeNN(param_1,local_48);
    }
    iVar4 = 1;
    local_48 = sqlite3MPrintf(param_1,"no such table column: %s.%s",param_3,param_4);
    bVar19 = true;
  }
  else {
    bVar19 = iVar4 != 0;
  }
  puVar12 = &DAT_004b7643;
  if (local_48 == 0) {
    puVar12 = (undefined *)0x0;
  }
  sqlite3ErrorWithMsg(param_1,iVar4,puVar12);
  if (local_48 != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if ((*(char *)(param_1 + 99) != '\0') || (uVar9 = 0, bVar19)) {
    uVar9 = apiHandleError(param_1,iVar4);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar9;
LAB_004b38a0:
  iVar16 = iVar16 + 1;
  plVar18 = plVar18 + 2;
  if (iVar16 == iVar5) goto LAB_004b38b4;
  goto LAB_004b37d0;
}

