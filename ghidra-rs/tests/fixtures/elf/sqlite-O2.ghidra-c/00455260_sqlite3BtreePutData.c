
undefined8
sqlite3BtreePutData(byte *param_1,undefined4 param_2,undefined4 param_3,undefined8 param_4)

{
  byte bVar1;
  undefined8 uVar2;
  
  bVar1 = *param_1;
  if (2 < bVar1) {
    uVar2 = btreeRestoreCursorPosition();
    if ((int)uVar2 != 0) {
      return uVar2;
    }
    bVar1 = *param_1;
  }
  if (bVar1 != 0) {
    return 4;
  }
  saveAllCursors_isra_0
            (*(undefined8 *)(*(long *)(param_1 + 0x20) + 0x10),*(undefined4 *)(param_1 + 0x50),
             param_1);
  if ((param_1[1] & 1) == 0) {
    return 8;
  }
  uVar2 = accessPayload(param_1,param_2,param_3,param_4,1);
  return uVar2;
}

