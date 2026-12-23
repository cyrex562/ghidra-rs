
void sqlite3WhereSplit(long param_1,byte *param_2,uint param_3)

{
  byte bVar1;
  byte *pbVar2;
  
  while (param_2 != (byte *)0x0) {
    pbVar2 = param_2;
    while ((*(uint *)(pbVar2 + 4) & 0x41000) != 0) {
      if ((*(uint *)(pbVar2 + 4) >> 0x12 & 1) == 0) {
        pbVar2 = *(byte **)(pbVar2 + 0x10);
      }
      else {
        pbVar2 = *(byte **)(*(long *)(pbVar2 + 0x20) + 8);
      }
      if (pbVar2 == (byte *)0x0) goto LAB_010c3a50;
    }
    bVar1 = *pbVar2;
    *(char *)(param_1 + 0x10) = (char)param_3;
    if ((uint)bVar1 != (param_3 & 0xff)) {
      whereClauseInsert(param_1,param_2,0);
      return;
    }
    sqlite3WhereSplit(param_1,*(undefined8 *)(pbVar2 + 0x10),param_3);
    param_2 = *(byte **)(pbVar2 + 0x18);
  }
LAB_010c3a50:
  *(char *)(param_1 + 0x10) = (char)param_3;
  return;
}

