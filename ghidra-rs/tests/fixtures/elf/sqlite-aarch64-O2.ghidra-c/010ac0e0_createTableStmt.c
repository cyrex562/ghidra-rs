
c_char * createTableStmt(long param_1,undefined8 *param_2)

{
  undefined *puVar1;
  undefined *puVar2;
  short sVar3;
  uint uVar4;
  c_char *s;
  usize uVar5;
  int iVar6;
  undefined8 *puVar7;
  int iVar8;
  char *pcVar9;
  c_char *s_00;
  ____const_u8 s_01;
  byte *pbVar10;
  uint uVar11;
  int iVar12;
  ulong uVar13;
  uint local_64;
  
  sVar3 = *(short *)((long)param_2 + 0x36);
  if (0 < sVar3) {
    puVar7 = (undefined8 *)param_2[1];
    iVar6 = 0;
    iVar12 = 0;
LAB_010ac120:
    pcVar9 = (char *)*puVar7;
    iVar8 = 0;
    do {
      if (*pcVar9 == '\"') {
        iVar8 = iVar8 + 1;
      }
      else if (*pcVar9 == '\0') goto code_r0x010ac148;
      iVar8 = iVar8 + 1;
      pcVar9 = pcVar9 + 1;
    } while( true );
  }
  iVar8 = 2;
LAB_010ac16c:
  pcVar9 = (char *)*param_2;
  iVar6 = 0;
  do {
    if (*pcVar9 == '\"') {
      iVar6 = iVar6 + 1;
    }
    else if (*pcVar9 == '\0') {
      iVar8 = iVar8 + iVar6;
      puVar1 = &DAT_010050e8;
      if (0x31 < iVar8) {
        puVar1 = &DAT_0100604b;
      }
      iVar6 = iVar8 + sVar3 * 6 + 0x23;
      puVar2 = &DAT_01005733;
      if (0x31 < iVar8) {
        puVar2 = &DAT_01005732;
      }
      s = (c_char *)sqlite3Malloc((long)iVar6);
      if (s == (c_char *)0x0) {
        if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
          *(undefined1 *)(param_1 + 99) = 1;
          if (0 < *(int *)(param_1 + 0xdc)) {
            *(undefined4 *)(param_1 + 400) = 1;
          }
          *(undefined2 *)(param_1 + 0x19c) = 0;
          *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
          if (*(long *)(param_1 + 0x158) != 0) {
            *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
          }
        }
      }
      else {
        sqlite3_snprintf(iVar6,s,"CREATE TABLE ");
        uVar5 = strlen(s);
        local_64 = (uint)uVar5 & 0x3fffffff;
        identPut(s,&local_64,*param_2);
        s[(int)local_64] = 0x28;
        uVar13 = (long)(int)local_64 + 1;
        if (0 < *(short *)((long)param_2 + 0x36)) {
          puVar7 = (undefined8 *)param_2[1];
          pcVar9 = "";
          if (0x31 < iVar8) {
            pcVar9 = "\n  ";
          }
          sqlite3_snprintf(iVar6 - (int)uVar13,s + uVar13,pcVar9);
          uVar5 = strlen(s + uVar13);
          local_64 = ((uint)uVar5 & 0x3fffffff) + (int)uVar13;
          identPut(s,&local_64,*puVar7);
          s_00 = *(c_char **)(&DAT_01107730 + (ulong)*(byte *)((long)puVar7 + 9) * 8);
          if (s_00 == (c_char *)0x0) {
            uVar11 = 0;
          }
          else {
            uVar5 = strlen(s_00);
            uVar11 = (uint)uVar5 & 0x3fffffff;
          }
          uVar4 = local_64;
          memcpyFast(s + (int)local_64,s_00,(ulong)uVar11);
          uVar13 = (ulong)(uVar4 + uVar11);
          if (1 < *(short *)((long)param_2 + 0x36)) {
            pbVar10 = (byte *)((long)puVar7 + 0x19);
            iVar8 = 1;
            do {
              iVar12 = (int)uVar13;
              sqlite3_snprintf(iVar6 - iVar12,s + iVar12,puVar1);
              uVar5 = strlen(s + iVar12);
              local_64 = ((uint)uVar5 & 0x3fffffff) + iVar12;
              identPut(s,&local_64,*(undefined8 *)(pbVar10 + -9));
              s_01 = *(____const_u8 *)(&DAT_01107730 + (ulong)*pbVar10 * 8);
              if (s_01 == (____const_u8)0x0) {
                uVar5 = 0;
              }
              else {
                uVar5 = strlen(s_01);
                uVar5 = (usize)((uint)uVar5 & 0x3fffffff);
              }
              uVar11 = local_64;
              pbVar10 = pbVar10 + 0x10;
              memcpyFast(s + (int)local_64,s_01,uVar5);
              iVar8 = iVar8 + 1;
              local_64 = uVar11 + (int)uVar5;
              uVar13 = (ulong)local_64;
            } while (iVar8 < *(short *)((long)param_2 + 0x36));
          }
        }
        sqlite3_snprintf(iVar6 - (int)uVar13,s + (int)uVar13,"%s",puVar2);
      }
      return s;
    }
    iVar6 = iVar6 + 1;
    pcVar9 = pcVar9 + 1;
  } while( true );
code_r0x010ac148:
  iVar6 = iVar6 + 1;
  iVar8 = iVar12 + iVar8;
  puVar7 = puVar7 + 2;
  iVar12 = iVar8 + 7;
  if (iVar6 == sVar3) goto code_r0x010ac160;
  goto LAB_010ac120;
code_r0x010ac160:
  iVar8 = iVar8 + 9;
  goto LAB_010ac16c;
}

