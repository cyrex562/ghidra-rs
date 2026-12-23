
void sqlite3DropIndex(long *param_1,long param_2,int param_3)

{
  bool bVar1;
  byte *pbVar2;
  uint uVar3;
  byte bVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  char *pcVar8;
  code *pcVar9;
  byte *pbVar10;
  long *plVar11;
  undefined4 uVar12;
  byte *pbVar13;
  ulong uVar14;
  long lVar15;
  long lVar16;
  undefined8 uVar17;
  long lVar18;
  undefined8 *puVar19;
  
  lVar16 = *param_1;
  if (*(char *)(lVar16 + 99) != '\0') goto LAB_010952b8;
  if (*(char *)(lVar16 + 0xc5) == '\0') {
    uVar6 = *(uint *)(lVar16 + 0x2c);
    lVar15 = *(long *)(*(long *)(lVar16 + 0x20) + 0x18);
    *(undefined1 *)(lVar16 + 0x60) = *(undefined1 *)(lVar15 + 0x71);
    if (((*(byte *)(lVar15 + 0x72) & 1) == 0) &&
       (iVar5 = sqlite3InitOne(lVar16,0,param_1 + 1,0), iVar5 != 0)) {
LAB_010953a8:
      *(int *)(param_1 + 3) = iVar5;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      goto LAB_010952b8;
    }
    uVar3 = *(uint *)(lVar16 + 0x28);
    if (1 < (int)uVar3) {
      lVar15 = (ulong)uVar3 * 0x20 + -8;
      uVar14 = (ulong)uVar3;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar16 + 0x20) + lVar15) + 0x72) & 1) == 0) &&
           (iVar5 = sqlite3InitOne(lVar16,(int)uVar14 + -1,param_1 + 1,0), iVar5 != 0))
        goto LAB_010953a8;
        lVar15 = lVar15 + -0x20;
        bVar1 = 2 < uVar14;
        uVar14 = uVar14 - 1;
      } while (bVar1);
    }
    if ((uVar6 & 1) == 0) {
      *(uint *)(lVar16 + 0x2c) = *(uint *)(lVar16 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar16 + 0x6b) != '\0') {
      *(uint *)(lVar16 + 0x2c) = *(uint *)(lVar16 + 0x2c) | 0x10;
    }
  }
  pbVar2 = *(byte **)(param_2 + 0x10);
  puVar7 = (undefined8 *)sqlite3FindIndex(lVar16,*(undefined8 *)(param_2 + 0x18),pbVar2);
  if (puVar7 == (undefined8 *)0x0) {
    if (param_3 == 0) {
      sqlite3ErrorMsg(param_1,"no such index: %S",param_2 + 8);
    }
    else {
      lVar15 = *param_1;
      iVar5 = *(int *)(lVar15 + 0x28);
      if (0 < iVar5) {
        lVar18 = 0;
        do {
          puVar7 = (undefined8 *)(*(long *)(lVar15 + 0x20) + lVar18 * 0x20);
          if (puVar7[1] != 0) {
            if (pbVar2 != (byte *)0x0) {
              pbVar10 = (byte *)*puVar7;
              pbVar13 = pbVar2;
              do {
                bVar4 = *pbVar13;
                if (bVar4 == *pbVar10) {
                  if (bVar4 == 0) break;
                }
                else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar10])
                goto LAB_01095400;
                pbVar13 = pbVar13 + 1;
                pbVar10 = pbVar10 + 1;
              } while( true );
            }
            uVar6 = 1 << (ulong)((uint)lVar18 & 0x1f);
            plVar11 = param_1;
            if ((long *)param_1[0x14] != (long *)0x0) {
              plVar11 = (long *)param_1[0x14];
            }
            if (((*(uint *)((long)plVar11 + 0x74) & uVar6) == 0) &&
               (*(uint *)((long)plVar11 + 0x74) = *(uint *)((long)plVar11 + 0x74) | uVar6,
               lVar18 == 1)) {
              sqlite3OpenTempDatabase();
              iVar5 = *(int *)(lVar15 + 0x28);
            }
          }
LAB_01095400:
          lVar18 = lVar18 + 1;
        } while (lVar18 < iVar5);
      }
      sqlite3ForceNotReadOnly(param_1);
    }
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    goto LAB_010952b8;
  }
  if ((*(ushort *)((long)puVar7 + 99) & 3) != 0) {
    sqlite3ErrorMsg(param_1,
                    "index associated with UNIQUE or PRIMARY KEY constraint cannot be dropped",0);
    goto LAB_010952b8;
  }
  if (puVar7[6] == 0) {
    uVar14 = 0xffff8000;
  }
  else {
    uVar14 = 0xffffffff;
    plVar11 = (long *)(*(long *)(lVar16 + 0x20) + 0x18);
    do {
      lVar15 = *plVar11;
      uVar14 = (ulong)((int)uVar14 + 1);
      plVar11 = plVar11 + 4;
    } while (lVar15 != puVar7[6]);
  }
  lVar15 = *param_1;
  iVar5 = (int)uVar14;
  pcVar9 = *(code **)(lVar15 + 0x1f0);
  pcVar8 = "sqlite_temp_master";
  if (iVar5 != 1) {
    pcVar8 = "sqlite_master";
  }
  if (pcVar9 != (code *)0x0) {
    puVar19 = (undefined8 *)puVar7[3];
    uVar17 = *(undefined8 *)
              (*(long *)(lVar16 + 0x20) + (-(uVar14 >> 0x1f) & 0xffffffe000000000 | uVar14 << 5));
    if ((*(char *)(lVar15 + 0xc5) == '\0') && (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar6 = (*pcVar9)(*(undefined8 *)(lVar15 + 0x1f8),9,pcVar8,0,uVar17,param_1[0x2a]);
      if (uVar6 == 1) {
LAB_01095688:
        uVar12 = 0x17;
        pcVar8 = "not authorized";
      }
      else {
        if ((uVar6 & 0xfffffffd) == 0) {
          if (uVar6 != 0) goto LAB_010952b8;
          lVar15 = *param_1;
          pcVar9 = *(code **)(lVar15 + 0x1f0);
          uVar12 = 0xc;
          if (iVar5 != 1) {
            uVar12 = 10;
          }
          if (pcVar9 == (code *)0x0) goto LAB_01095560;
          goto LAB_01095550;
        }
LAB_010956a0:
        uVar12 = 1;
        pcVar8 = "authorizer malfunction";
      }
      sqlite3ErrorMsg(param_1,pcVar8);
      *(undefined4 *)(param_1 + 3) = uVar12;
      goto LAB_010952b8;
    }
    uVar12 = 0xc;
    if (iVar5 != 1) {
      uVar12 = 10;
    }
LAB_01095550:
    if ((*(char *)(lVar15 + 0xc5) == '\0') && (*(char *)((long)param_1 + 0x10c) == '\0')) {
      uVar6 = (*pcVar9)(*(undefined8 *)(lVar15 + 0x1f8),uVar12,*puVar7,*puVar19,uVar17,param_1[0x2a]
                       );
      if (uVar6 == 1) goto LAB_01095688;
      if ((uVar6 & 0xfffffffd) != 0) goto LAB_010956a0;
      if (uVar6 != 0) goto LAB_010952b8;
    }
  }
LAB_01095560:
  lVar15 = param_1[2];
  if (lVar15 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar15 = sqlite3VdbeCreate(param_1);
    if (lVar15 == 0) goto LAB_010952b8;
  }
  sqlite3BeginWriteOperation(param_1,1,uVar14);
  sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'index\'",
                     *(undefined8 *)(*(long *)(lVar16 + 0x20) + (long)iVar5 * 0x20),*puVar7);
  sqlite3ClearStatTables(param_1,uVar14,&DAT_010010b8,*puVar7);
  sqlite3ChangeCookie(param_1,uVar14);
  destroyRootPage(param_1,*(undefined4 *)(puVar7 + 0xb),uVar14);
  sqlite3VdbeAddOp4(lVar15,0x96,uVar14,0,0,*puVar7,0);
LAB_010952b8:
  sqlite3SrcListDelete(lVar16,param_2);
  return;
}

