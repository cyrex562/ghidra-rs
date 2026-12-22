
undefined8 handleMovedCursor(long param_1)

{
  byte *pbVar1;
  undefined8 uVar2;
  
  pbVar1 = *(byte **)(param_1 + 0x30);
  if (2 < *pbVar1) {
    uVar2 = btreeRestoreCursorPosition(pbVar1);
    if ((int)uVar2 == 0) {
      if (*pbVar1 == 0) {
        *(undefined4 *)(param_1 + 0x20) = 0;
        return 0;
      }
      uVar2 = 0;
    }
    *(undefined4 *)(param_1 + 0x20) = 0;
    *(undefined1 *)(param_1 + 2) = 1;
    return uVar2;
  }
  if (*pbVar1 == 0) {
    *(undefined4 *)(param_1 + 0x20) = 0;
    return 0;
  }
  *(undefined4 *)(param_1 + 0x20) = 0;
  *(undefined1 *)(param_1 + 2) = 1;
  return 0;
}

