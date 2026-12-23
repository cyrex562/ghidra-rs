
undefined8
sqlite3BtreePutData(byte *param_1,undefined4 param_2,undefined4 param_3,undefined8 param_4)

{
  int iVar1;
  undefined8 uVar2;
  byte *pbVar3;
  byte bVar4;
  
  bVar4 = *param_1;
  if (2 < bVar4) {
    uVar2 = btreeRestoreCursorPosition(param_1);
    if ((int)uVar2 != 0) {
      return uVar2;
    }
    bVar4 = *param_1;
  }
  if (bVar4 == 0) {
    pbVar3 = *(byte **)(*(long *)(param_1 + 0x20) + 0x10);
    if (pbVar3 != (byte *)0x0) {
      iVar1 = *(int *)(param_1 + 0x50);
      do {
        if ((pbVar3 != param_1) && ((iVar1 == 0 || (*(int *)(pbVar3 + 0x50) == iVar1)))) {
          saveCursorsOnList(pbVar3,iVar1,param_1);
          bVar4 = param_1[1];
          goto joined_r0x01040d4c;
        }
        pbVar3 = *(byte **)(pbVar3 + 0x28);
      } while (pbVar3 != (byte *)0x0);
    }
    bVar4 = param_1[1];
    param_1[1] = bVar4 & 0xdf;
joined_r0x01040d4c:
    if ((bVar4 & 1) != 0) {
      uVar2 = accessPayload(param_1,param_2,param_3,param_4,1);
      return uVar2;
    }
    uVar2 = 8;
  }
  else {
    uVar2 = 4;
  }
  return uVar2;
}

