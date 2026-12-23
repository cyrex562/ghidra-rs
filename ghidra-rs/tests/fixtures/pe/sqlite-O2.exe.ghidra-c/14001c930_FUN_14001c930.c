
longlong FUN_14001c930(longlong param_1)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  longlong lVar4;
  
  if (param_1 == 0) {
    lVar4 = 0;
  }
  else {
    do {
      do {
        lVar4 = param_1;
        param_1 = lVar4 + -1;
      } while (*(char *)(lVar4 + -1) != '\0');
    } while (((*(char *)(lVar4 + -2) != '\0') || (*(char *)(lVar4 + -3) != '\0')) ||
            (*(char *)(lVar4 + -4) != '\0'));
    uVar2 = FUN_1400d1d60(lVar4);
    uVar3 = (ulonglong)(uVar2 & 0x3fffffff);
    if (*(char *)(lVar4 + 1 + uVar3) == '\0') {
      lVar4 = lVar4 + uVar3;
    }
    else {
      lVar4 = lVar4 + uVar3 + 1;
      do {
        uVar2 = FUN_1400d1d60(lVar4);
        lVar1 = lVar4 + (ulonglong)(uVar2 & 0x3fffffff);
        uVar2 = FUN_1400d1d60(lVar4 + (ulonglong)(uVar2 & 0x3fffffff) + 1);
        uVar3 = (ulonglong)(uVar2 & 0x3fffffff);
        lVar4 = uVar3 + lVar1 + 2;
      } while (*(char *)(uVar3 + 2 + lVar1) != '\0');
      lVar4 = uVar3 + lVar1 + 1;
    }
    uVar2 = FUN_1400d1d60(lVar4 + 2);
    lVar4 = (ulonglong)(uVar2 & 0x3fffffff) + lVar4 + 3;
  }
  return lVar4;
}

