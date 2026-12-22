
undefined8 sqlite3BtreeNext(char *param_1)

{
  short sVar1;
  ushort uVar2;
  undefined8 uVar3;
  
  param_1[1] = param_1[1] & 0xf9;
  param_1[0x46] = '\0';
  param_1[0x47] = '\0';
  if (*param_1 == '\0') {
    sVar1 = *(short *)(param_1 + 0x56);
    uVar2 = sVar1 + 1;
    *(ushort *)(param_1 + 0x56) = uVar2;
    if (uVar2 < *(ushort *)(*(long *)(param_1 + 0x88) + 0x18)) {
      if (*(char *)(*(long *)(param_1 + 0x88) + 8) == '\0') {
        uVar3 = moveToLeftmost();
        return uVar3;
      }
      return 0;
    }
    *(short *)(param_1 + 0x56) = sVar1;
  }
  uVar3 = btreeNext_constprop_0();
  return uVar3;
}

