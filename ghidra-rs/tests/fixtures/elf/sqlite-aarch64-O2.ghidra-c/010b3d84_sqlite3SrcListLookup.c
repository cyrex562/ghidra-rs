
long sqlite3SrcListLookup(long *param_1,long param_2)

{
  byte bVar1;
  int iVar2;
  long lVar3;
  undefined8 *puVar4;
  long lVar5;
  byte *pbVar6;
  long *plVar7;
  byte *pbVar8;
  long lVar9;
  
  if (*(long *)(param_2 + 8) == 0) {
    puVar4 = (undefined8 *)(param_2 + 0x10);
  }
  else {
    lVar5 = -0x100000000;
    plVar7 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar9 = *plVar7;
      lVar5 = lVar5 + 0x100000000;
      plVar7 = plVar7 + 4;
    } while (lVar9 != *(long *)(param_2 + 8));
    puVar4 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (lVar5 >> 0x1b));
  }
  lVar5 = sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar4);
  lVar9 = *(long *)(param_2 + 0x28);
  if ((lVar9 != 0) &&
     (((lVar3 = *param_1, lVar3 != 0 && (*(long *)(lVar3 + 0x2f8) != 0)) ||
      (iVar2 = *(int *)(lVar9 + 0x2c) + -1, *(int *)(lVar9 + 0x2c) = iVar2, iVar2 == 0)))) {
    deleteTable(lVar3);
  }
  *(long *)(param_2 + 0x28) = lVar5;
  if ((lVar5 != 0) &&
     (*(int *)(lVar5 + 0x2c) = *(int *)(lVar5 + 0x2c) + 1,
     (*(ushort *)(param_2 + 0x45) >> 1 & 1) != 0)) {
    puVar4 = *(undefined8 **)(lVar5 + 0x10);
    if (puVar4 != (undefined8 *)0x0) {
LAB_010b3e50:
      pbVar6 = (byte *)*puVar4;
      pbVar8 = *(byte **)(param_2 + 0x68);
      do {
        bVar1 = *pbVar6;
        if (bVar1 == *pbVar8) {
          if (bVar1 == 0) {
            *(undefined8 **)(param_2 + 0x70) = puVar4;
            return lVar5;
          }
        }
        else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar8]) goto LAB_010b3e8c;
        pbVar6 = pbVar6 + 1;
        pbVar8 = pbVar8 + 1;
      } while( true );
    }
LAB_010b3e94:
    sqlite3ErrorMsg(param_1,"no such index: %s",*(byte **)(param_2 + 0x68),0);
    lVar5 = 0;
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
  }
  return lVar5;
LAB_010b3e8c:
  puVar4 = (undefined8 *)puVar4[5];
  if (puVar4 == (undefined8 *)0x0) goto LAB_010b3e94;
  goto LAB_010b3e50;
}

