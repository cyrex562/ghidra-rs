
undefined8 isAlterableTable(long *param_1,undefined8 *param_2)

{
  byte *pbVar1;
  long lVar2;
  char *pcVar3;
  byte *pbVar4;
  
  pbVar1 = (byte *)*param_2;
  if (pbVar1 == (byte *)0x0) {
LAB_00435e37:
    if ((*(uint *)(param_2 + 6) & 0x8000) == 0) {
      if ((((*(uint *)(param_2 + 6) & 0x1000) == 0) ||
          (lVar2 = *param_1, (*(byte *)(lVar2 + 0x33) & 0x10) == 0)) ||
         (*(long *)(lVar2 + 0x230) != 0)) {
        return 0;
      }
      if (*(int *)(lVar2 + 0xdc) != 0) {
        return 0;
      }
      if ((0 < *(int *)(lVar2 + 0x214)) && (*(long *)(lVar2 + 0x238) == 0)) {
        return 0;
      }
    }
  }
  else {
    pcVar3 = "sqlite_";
    pbVar4 = pbVar1;
    do {
      if ((*pbVar4 == 0) || (sqlite3UpperToLower[*pbVar4] != sqlite3UpperToLower[(byte)*pcVar3])) {
        if (sqlite3UpperToLower[*pbVar4] != sqlite3UpperToLower[(byte)*pcVar3]) goto LAB_00435e37;
        break;
      }
      pbVar4 = pbVar4 + 1;
      pcVar3 = pcVar3 + 1;
    } while (pbVar4 != pbVar1 + 7);
  }
  sqlite3ErrorMsg(param_1,"table %s may not be altered",pbVar1);
  return 1;
}

