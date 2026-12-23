
int handleMovedCursor(long param_1)

{
  int iVar1;
  byte bVar2;
  byte *pbVar3;
  
  pbVar3 = *(byte **)(param_1 + 0x30);
  bVar2 = *pbVar3;
  if (2 < bVar2) {
    iVar1 = btreeRestoreCursorPosition(pbVar3);
    if (iVar1 != 0) {
      *(undefined4 *)(param_1 + 0x20) = 0;
      goto LAB_01073764;
    }
    bVar2 = *pbVar3;
  }
  iVar1 = 0;
  *(undefined4 *)(param_1 + 0x20) = 0;
  if (bVar2 == 0) {
    return 0;
  }
LAB_01073764:
  *(undefined1 *)(param_1 + 2) = 1;
  return iVar1;
}

