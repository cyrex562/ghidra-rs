
undefined8 sqlite3BtreeNext(char *param_1)

{
  ushort uVar1;
  short sVar2;
  ushort uVar3;
  undefined8 uVar4;
  
  param_1[0x46] = '\0';
  param_1[0x47] = '\0';
  param_1[1] = param_1[1] & 0xf9;
  if (*param_1 != '\0') {
    uVar4 = btreeNext();
    return uVar4;
  }
  sVar2 = *(short *)(param_1 + 0x56);
  uVar3 = *(ushort *)(*(long *)(param_1 + 0x88) + 0x18);
  uVar1 = sVar2 + 1;
  *(ushort *)(param_1 + 0x56) = uVar1;
  if (uVar3 <= uVar1) {
    *(short *)(param_1 + 0x56) = sVar2;
    uVar4 = btreeNext();
    return uVar4;
  }
  if (*(char *)(*(long *)(param_1 + 0x88) + 8) == '\0') {
    uVar4 = moveToLeftmost();
    return uVar4;
  }
  return 0;
}

