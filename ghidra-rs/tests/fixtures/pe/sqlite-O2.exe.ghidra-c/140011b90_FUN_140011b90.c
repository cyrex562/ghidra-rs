
byte * FUN_140011b90(longlong param_1,int param_2,longlong param_3)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  undefined8 uVar4;
  byte *pbVar5;
  byte *pbVar6;
  longlong lVar7;
  
  iVar3 = *(int *)(param_1 + 0x98);
  if (*(int *)(param_1 + 0x9c) < iVar3 + param_2) {
    uVar4 = FUN_140053640(param_1);
    if ((int)uVar4 != 0) {
      return (byte *)0x0;
    }
    iVar3 = *(int *)(param_1 + 0x98);
  }
  pbVar5 = (byte *)((longlong)iVar3 * 0x18 + *(longlong *)(param_1 + 0x90));
  lVar7 = 0;
  pbVar6 = pbVar5;
  do {
    bVar1 = *(byte *)(param_3 + lVar7 * 4);
    *pbVar6 = bVar1;
    *(int *)(pbVar6 + 4) = (int)*(char *)(param_3 + 1 + lVar7 * 4);
    cVar2 = *(char *)(param_3 + 2 + lVar7 * 4);
    *(int *)(pbVar6 + 8) = (int)cVar2;
    if ((((&DAT_140100250)[bVar1] & 1) != 0) && ('\0' < cVar2)) {
      *(int *)(pbVar6 + 8) = (int)cVar2 + *(int *)(param_1 + 0x98);
    }
    *(int *)(pbVar6 + 0xc) = (int)*(char *)(param_3 + 3 + lVar7 * 4);
    pbVar6[1] = 0;
    pbVar6[0x10] = 0;
    pbVar6[0x11] = 0;
    pbVar6[0x12] = 0;
    pbVar6[0x13] = 0;
    pbVar6[0x14] = 0;
    pbVar6[0x15] = 0;
    pbVar6[0x16] = 0;
    pbVar6[0x17] = 0;
    pbVar6[2] = 0;
    pbVar6[3] = 0;
    pbVar6 = pbVar6 + 0x18;
    lVar7 = lVar7 + 1;
  } while (param_2 != (int)lVar7);
  *(int *)(param_1 + 0x98) = *(int *)(param_1 + 0x98) + param_2;
  return pbVar5;
}

