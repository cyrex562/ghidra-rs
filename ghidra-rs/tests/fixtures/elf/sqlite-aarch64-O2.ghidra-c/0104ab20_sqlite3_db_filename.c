
undefined8 sqlite3_db_filename(long param_1,byte *param_2)

{
  byte bVar1;
  undefined8 uVar2;
  long lVar3;
  int iVar4;
  ulong uVar5;
  undefined8 *puVar6;
  byte *pbVar7;
  byte *pbVar8;
  
  if (param_2 == (byte *)0x0) {
    lVar3 = *(long *)(param_1 + 0x20);
LAB_0104abe4:
    uVar5 = 0;
LAB_0104abf0:
    lVar3 = *(long *)(lVar3 + uVar5 * 0x20 + 8);
    if (lVar3 == 0) {
      return 0;
    }
    lVar3 = **(long **)(lVar3 + 8);
    if (*(char *)(lVar3 + 0x13) != '\0') {
      return 0x1007b5b;
    }
    uVar2 = *(undefined8 *)(lVar3 + 0xd0);
  }
  else {
    uVar5 = (ulong)(*(int *)(param_1 + 0x28) - 1);
    if (*(int *)(param_1 + 0x28) < 1) {
      return 0;
    }
    lVar3 = *(long *)(param_1 + 0x20);
    puVar6 = (undefined8 *)(lVar3 + uVar5 * 0x20);
    do {
      pbVar7 = (byte *)*puVar6;
      iVar4 = (int)uVar5;
      if (pbVar7 != (byte *)0x0) {
        pbVar8 = param_2;
        do {
          bVar1 = *pbVar7;
          if (bVar1 == *pbVar8) {
            if (bVar1 == 0) {
              if (iVar4 < 0) {
                return 0;
              }
              goto LAB_0104abf0;
            }
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      if (iVar4 == 0) {
        pbVar7 = &DAT_01002ed9;
        pbVar8 = param_2;
        do {
          bVar1 = *pbVar7;
          if (bVar1 == *pbVar8) {
            if (bVar1 == 0) goto LAB_0104abe4;
          }
          else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      uVar2 = 0;
      uVar5 = (ulong)(iVar4 - 1);
      puVar6 = puVar6 + -4;
    } while (0 < iVar4);
  }
  return uVar2;
}

