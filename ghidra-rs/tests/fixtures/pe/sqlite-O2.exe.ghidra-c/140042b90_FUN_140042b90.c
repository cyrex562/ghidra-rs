
int FUN_140042b90(ulonglong param_1)

{
  undefined8 in_RAX;
  undefined6 uVar2;
  ulonglong uVar1;
  ulonglong uVar3;
  bool bVar4;
  
  uVar2 = (undefined6)((ulonglong)in_RAX >> 0x10);
  if (param_1 < 8) {
    if (param_1 < 2) {
      return 0;
    }
    uVar1 = CONCAT62(uVar2,0x28);
    do {
      uVar1 = (ulonglong)((int)uVar1 - 10);
      bVar4 = param_1 < 4;
      param_1 = param_1 * 2;
    } while (bVar4);
  }
  else {
    uVar1 = CONCAT62(uVar2,0x28);
    if (0xff < param_1) {
      uVar1 = CONCAT62(uVar2,0x28);
      uVar3 = param_1;
      do {
        uVar1 = (ulonglong)((int)uVar1 + 0x28);
        param_1 = uVar3 >> 4;
        bVar4 = 0xfff < uVar3;
        uVar3 = param_1;
      } while (bVar4);
    }
    if (0xf < param_1) {
      uVar3 = param_1;
      do {
        uVar1 = (ulonglong)((int)uVar1 + 10);
        param_1 = uVar3 >> 1;
        bVar4 = 0x1f < uVar3;
        uVar3 = param_1;
      } while (bVar4);
    }
  }
  return (int)CONCAT62((int6)(uVar1 >> 0x10),
                       (short)uVar1 +
                       *(short *)(&DAT_1400ff670 + (ulonglong)((uint)param_1 & 7) * 2)) + -10;
}

