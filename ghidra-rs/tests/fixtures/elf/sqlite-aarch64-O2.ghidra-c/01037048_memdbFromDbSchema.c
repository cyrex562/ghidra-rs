
undefined8 * memdbFromDbSchema(long param_1,byte *param_2)

{
  long *plVar1;
  byte bVar2;
  long lVar3;
  undefined8 *puVar4;
  int iVar5;
  ulong uVar6;
  long *plVar7;
  byte *pbVar8;
  byte *pbVar9;
  
  if (param_2 == (byte *)0x0) {
    lVar3 = *(long *)(param_1 + 0x20);
LAB_0103710c:
    uVar6 = 0;
LAB_01037118:
    plVar7 = *(long **)(lVar3 + uVar6 * 0x20 + 8);
    if (plVar7 != (long *)0x0) {
      plVar1 = (long *)plVar7[1];
      plVar1[1] = *plVar7;
      puVar4 = *(undefined8 **)(*plVar1 + 0x48);
      if ((undefined1 *)*puVar4 == memdb_io_methods) {
        if (*(long *)(puVar4[1] + 0x40) != 0) {
          puVar4 = (undefined8 *)0x0;
        }
        return puVar4;
      }
    }
  }
  else {
    uVar6 = (ulong)(*(int *)(param_1 + 0x28) - 1);
    if (0 < *(int *)(param_1 + 0x28)) {
      lVar3 = *(long *)(param_1 + 0x20);
      puVar4 = (undefined8 *)(lVar3 + uVar6 * 0x20);
      do {
        pbVar8 = (byte *)*puVar4;
        iVar5 = (int)uVar6;
        if (pbVar8 != (byte *)0x0) {
          pbVar9 = param_2;
          do {
            bVar2 = *pbVar8;
            if (bVar2 == *pbVar9) {
              if (bVar2 == 0) {
                if (iVar5 < 0) {
                  return (undefined8 *)0x0;
                }
                goto LAB_01037118;
              }
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar9]) break;
            pbVar8 = pbVar8 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
        if (iVar5 == 0) {
          pbVar8 = &DAT_01002ed9;
          pbVar9 = param_2;
          do {
            bVar2 = *pbVar8;
            if (bVar2 == *pbVar9) {
              if (bVar2 == 0) goto LAB_0103710c;
            }
            else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar9]) break;
            pbVar8 = pbVar8 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
        uVar6 = (ulong)(iVar5 - 1);
        puVar4 = puVar4 + -4;
        if (iVar5 < 1) {
          return (undefined8 *)0x0;
        }
      } while( true );
    }
  }
  return (undefined8 *)0x0;
}

