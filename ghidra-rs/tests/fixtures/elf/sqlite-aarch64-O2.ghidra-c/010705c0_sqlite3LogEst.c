
int sqlite3LogEst(ulong param_1)

{
  bool bVar1;
  ulong uVar2;
  int iVar3;
  
  if (param_1 < 8) {
    if (param_1 < 2) {
      return 0;
    }
    iVar3 = 0x28;
    do {
      bVar1 = param_1 < 4;
      param_1 = param_1 << 1;
      iVar3 = iVar3 + -10;
    } while (bVar1);
  }
  else {
    iVar3 = 0x28;
    uVar2 = param_1;
    if (0xff < param_1) {
      do {
        param_1 = uVar2 >> 4;
        iVar3 = iVar3 + 0x28;
        bVar1 = 0xfff < uVar2;
        uVar2 = param_1;
      } while (bVar1);
    }
    uVar2 = param_1;
    if (0xf < param_1) {
      do {
        param_1 = uVar2 >> 1;
        iVar3 = iVar3 + 10;
        bVar1 = 0x1f < uVar2;
        uVar2 = param_1;
      } while (bVar1);
    }
  }
  return iVar3 + (uint)*(ushort *)("0123456789:;<=>?`abcdefghijklmno" + (param_1 & 7) * 2 + 0x20) +
         -10;
}

