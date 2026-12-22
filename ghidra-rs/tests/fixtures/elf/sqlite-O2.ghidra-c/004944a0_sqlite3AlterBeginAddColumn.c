
void sqlite3AlterBeginAddColumn(long *param_1,long param_2)

{
  byte bVar1;
  short sVar2;
  undefined4 uVar3;
  long lVar4;
  undefined8 uVar5;
  int iVar6;
  int iVar7;
  undefined8 *puVar8;
  long *plVar9;
  long lVar10;
  byte *pbVar11;
  long lVar12;
  char cVar13;
  undefined8 *puVar14;
  
  lVar4 = *param_1;
  if ((*(char *)(lVar4 + 99) == '\0') &&
     (puVar8 = (undefined8 *)sqlite3LocateTableItem(param_1,0,param_2 + 8),
     puVar8 != (undefined8 *)0x0)) {
    if (*(char *)((long)puVar8 + 0x3f) == '\x01') {
      sqlite3ErrorMsg(param_1,"virtual tables may not be altered");
    }
    else if (*(char *)((long)puVar8 + 0x3f) == '\x02') {
      sqlite3ErrorMsg(param_1,"Cannot add a column to a view");
    }
    else {
      iVar6 = isAlterableTable(param_1,puVar8);
      if (iVar6 == 0) {
        plVar9 = (long *)param_1[0x14];
        if ((long *)param_1[0x14] == (long *)0x0) {
          plVar9 = param_1;
        }
        *(undefined1 *)((long)plVar9 + 0x21) = 1;
        lVar10 = puVar8[0xc];
        if (lVar10 == 0) {
          iVar6 = -0x8000;
        }
        else {
          iVar6 = 0;
          if (lVar10 != *(long *)(*(long *)(lVar4 + 0x20) + 0x18)) {
            iVar6 = 0;
            plVar9 = (long *)(*(long *)(lVar4 + 0x20) + 0x38);
            do {
              iVar6 = iVar6 + 1;
              lVar12 = *plVar9;
              plVar9 = plVar9 + 4;
            } while (lVar10 != lVar12);
          }
        }
        plVar9 = (long *)sqlite3DbMallocZero(lVar4,0x68);
        if (plVar9 != (long *)0x0) {
          param_1[0x27] = (long)plVar9;
          *(undefined4 *)((long)plVar9 + 0x2c) = 1;
          sVar2 = *(short *)((long)puVar8 + 0x36);
          *(short *)((long)plVar9 + 0x36) = sVar2;
          iVar7 = sVar2 + -1;
          if (iVar7 < 0) {
            iVar7 = sVar2 + 6;
          }
          lVar10 = sqlite3DbMallocZero(lVar4,(long)((iVar7 >> 3) * 8 + 8) << 4);
          uVar5 = *puVar8;
          plVar9[1] = lVar10;
          lVar10 = sqlite3MPrintf(lVar4,"sqlite_altertab_%s",uVar5);
          *plVar9 = lVar10;
          if (((void *)plVar9[1] != (void *)0x0) && (lVar10 != 0)) {
            memcpy((void *)plVar9[1],(void *)puVar8[1],(long)*(short *)((long)plVar9 + 0x36) << 4);
            if (0 < *(short *)((long)plVar9 + 0x36)) {
              lVar10 = 0;
              do {
                puVar14 = (undefined8 *)(lVar10 * 0x10 + plVar9[1]);
                pbVar11 = (byte *)sqlite3DbStrDup(lVar4);
                *puVar14 = pbVar11;
                if (pbVar11 == (byte *)0x0) {
                  cVar13 = '\0';
                }
                else {
                  cVar13 = '\0';
                  bVar1 = *pbVar11;
                  while (bVar1 != 0) {
                    pbVar11 = pbVar11 + 1;
                    cVar13 = cVar13 + sqlite3UpperToLower[bVar1];
                    bVar1 = *pbVar11;
                  }
                }
                *(char *)((long)puVar14 + 0xb) = cVar13;
                lVar10 = lVar10 + 1;
              } while ((int)lVar10 < (int)*(short *)((long)plVar9 + 0x36));
            }
            lVar12 = sqlite3ExprListDup(lVar4,puVar8[10],0);
            lVar10 = *(long *)(lVar4 + 0x20);
            plVar9[10] = lVar12;
            plVar9[0xc] = *(long *)((long)iVar6 * 0x20 + lVar10 + 0x18);
            uVar3 = *(undefined4 *)(puVar8 + 8);
            *(undefined4 *)((long)plVar9 + 0x2c) = 1;
            *(undefined4 *)(plVar9 + 8) = uVar3;
          }
        }
      }
    }
  }
  sqlite3SrcListDelete(lVar4,param_2);
  return;
}

