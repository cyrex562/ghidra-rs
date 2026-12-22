
void sqlite3AddPrimaryKey
               (undefined8 *param_1,int *param_2,undefined4 param_3,int param_4,int param_5)

{
  int *piVar1;
  byte bVar2;
  ushort uVar3;
  undefined8 *puVar4;
  char *pcVar5;
  code *pcVar6;
  long *plVar7;
  long *plVar8;
  char cVar9;
  long lVar10;
  undefined8 uVar11;
  undefined2 uVar12;
  int iVar13;
  int iVar14;
  int *piVar15;
  undefined1 uVar16;
  uint uVar17;
  
  puVar4 = (undefined8 *)param_1[0x27];
  if (puVar4 == (undefined8 *)0x0) {
joined_r0x004a9dec:
    if (param_2 == (int *)0x0) {
      return;
    }
  }
  else {
    if ((*(uint *)(puVar4 + 6) & 4) != 0) {
      sqlite3ErrorMsg(param_1,"table \"%s\" has more than one primary key",*puVar4);
      goto joined_r0x004a9dec;
    }
    *(uint *)(puVar4 + 6) = *(uint *)(puVar4 + 6) | 4;
    if (param_2 == (int *)0x0) {
      iVar14 = *(short *)((long)puVar4 + 0x36) + -1;
      uVar12 = (undefined2)iVar14;
      plVar7 = (long *)((long)iVar14 * 0x10 + puVar4[1]);
      uVar3 = *(ushort *)((long)plVar7 + 0xe);
      *(ushort *)((long)plVar7 + 0xe) = uVar3 | 1;
      if ((uVar3 & 0x60) != 0) {
        sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY");
      }
LAB_004a9bf9:
      if (((*(byte *)(plVar7 + 1) & 0xf0) == 0x40) && (param_5 != 1)) {
        uVar17 = param_4 << 3;
        uVar16 = (undefined1)param_3;
        if (*(byte *)((long)param_1 + 0x10c) < 2) {
          *(uint *)(puVar4 + 6) = *(uint *)(puVar4 + 6) | uVar17;
          *(undefined2 *)((long)puVar4 + 0x34) = uVar12;
          *(undefined1 *)((long)puVar4 + 0x3e) = uVar16;
          if (param_2 == (int *)0x0) {
            return;
          }
        }
        else {
          if (param_2 == (int *)0x0) {
            *(uint *)(puVar4 + 6) = *(uint *)(puVar4 + 6) | uVar17;
            *(undefined2 *)((long)puVar4 + 0x34) = uVar12;
            *(undefined1 *)((long)puVar4 + 0x3e) = uVar16;
            return;
          }
          for (lVar10 = *(long *)(param_2 + 2);
              (lVar10 != 0 && ((*(byte *)(lVar10 + 5) & 0x10) != 0));
              lVar10 = *(long *)(lVar10 + 0x10)) {
          }
          for (plVar7 = (long *)param_1[0x31]; plVar7 != (long *)0x0; plVar7 = (long *)plVar7[3]) {
            if (*plVar7 == lVar10) {
              *plVar7 = (long)puVar4 + 0x34;
              *(uint *)(puVar4 + 6) = *(uint *)(puVar4 + 6) | uVar17;
              *(undefined2 *)((long)puVar4 + 0x34) = uVar12;
              *(undefined1 *)((long)puVar4 + 0x3e) = uVar16;
              goto LAB_004a9e9f;
            }
          }
          *(uint *)(puVar4 + 6) = *(uint *)(puVar4 + 6) | uVar17;
          *(undefined2 *)((long)puVar4 + 0x34) = uVar12;
          *(undefined1 *)((long)puVar4 + 0x3e) = uVar16;
        }
LAB_004a9e9f:
        *(char *)((long)param_1 + 0x10a) = (char)param_2[6];
        sqlite3HasExplicitNulls_part_0(param_1,param_2);
        uVar11 = *param_1;
        goto LAB_004a9ceb;
      }
      if (param_4 == 0) goto LAB_004a9c99;
      sqlite3ErrorMsg(param_1,"AUTOINCREMENT is only allowed on an INTEGER PRIMARY KEY");
      goto joined_r0x004a9dec;
    }
    iVar14 = *param_2;
    if (0 < iVar14) {
      piVar15 = param_2 + 2;
      plVar7 = (long *)0x0;
      iVar13 = -1;
      piVar1 = piVar15 + (long)iVar14 * 6;
      do {
        pcVar5 = *(char **)piVar15;
        while( true ) {
          if (pcVar5 == (char *)0x0) {
                    /* WARNING: Does not return */
            pcVar6 = (code *)invalidInstructionException();
            (*pcVar6)();
          }
          if ((pcVar5[5] & 0x10U) == 0) break;
          pcVar5 = *(char **)(pcVar5 + 0x10);
        }
        cVar9 = *pcVar5;
        if (cVar9 == 't') {
          *pcVar5 = ';';
LAB_004a9d04:
          if (0 < *(short *)((long)puVar4 + 0x36)) {
            plVar8 = (long *)puVar4[1];
            iVar13 = 0;
LAB_004a9d30:
            lVar10 = 0;
            do {
              bVar2 = *(byte *)(*(long *)(pcVar5 + 8) + lVar10);
              if (bVar2 == *(byte *)(*plVar8 + lVar10)) {
                if (bVar2 == 0) {
                  uVar3 = *(ushort *)((long)plVar8 + 0xe);
                  *(ushort *)((long)plVar8 + 0xe) = uVar3 | 1;
                  if ((uVar3 & 0x60) != 0) {
                    sqlite3ErrorMsg(param_1,"generated columns cannot be part of the PRIMARY KEY");
                  }
                  plVar7 = plVar8;
                  goto LAB_004a9bd4;
                }
              }
              else if (sqlite3UpperToLower[bVar2] !=
                       sqlite3UpperToLower[*(byte *)(*plVar8 + lVar10)]) goto LAB_004a9d80;
              lVar10 = lVar10 + 1;
            } while( true );
          }
          iVar13 = 0;
        }
        else if (cVar9 == 'p') {
          if (**(char **)(pcVar5 + 0x10) == 't') {
            **(char **)(pcVar5 + 0x10) = ';';
            cVar9 = *pcVar5;
            goto LAB_004a9bca;
          }
        }
        else {
LAB_004a9bca:
          if (cVar9 == ';') goto LAB_004a9d04;
        }
LAB_004a9bd4:
        uVar12 = (undefined2)iVar13;
        piVar15 = piVar15 + 6;
      } while (piVar1 != piVar15);
      if ((iVar14 == 1) && (plVar7 != (long *)0x0)) goto LAB_004a9bf9;
    }
    if (param_4 == 0) {
LAB_004a9c99:
      sqlite3CreateIndex(param_1,0,0,0,param_2,param_3,0,0,param_5,0,2);
      return;
    }
    sqlite3ErrorMsg(param_1,"AUTOINCREMENT is only allowed on an INTEGER PRIMARY KEY");
  }
  uVar11 = *param_1;
LAB_004a9ceb:
  exprListDeleteNN(uVar11,param_2);
  return;
LAB_004a9d80:
  iVar13 = iVar13 + 1;
  plVar8 = plVar8 + 2;
  if (*(short *)((long)puVar4 + 0x36) == iVar13) goto LAB_004a9bd4;
  goto LAB_004a9d30;
}

