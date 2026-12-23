
longlong FUN_14001c4c0(longlong param_1,uint param_2)

{
  bool bVar1;
  uint uVar2;
  longlong lVar3;
  char cVar4;
  longlong lVar5;
  
  if ((int)param_2 < 0 || param_1 == 0) {
    lVar3 = 0;
  }
  else {
    do {
      do {
        lVar3 = param_1;
        param_1 = lVar3 + -1;
      } while (*(char *)(lVar3 + -1) != '\0');
    } while (((*(char *)(lVar3 + -2) != '\0') || (*(char *)(lVar3 + -3) != '\0')) ||
            (*(char *)(lVar3 + -4) != '\0'));
    uVar2 = FUN_1400d1d60(lVar3);
    lVar5 = lVar3 + (ulonglong)(uVar2 & 0x3fffffff) + 1;
    cVar4 = *(char *)(lVar3 + 1 + (ulonglong)(uVar2 & 0x3fffffff));
    if (0 < (int)param_2 && cVar4 != '\0') {
      do {
        uVar2 = FUN_1400d1d60(lVar5);
        lVar3 = lVar5 + (ulonglong)(uVar2 & 0x3fffffff);
        uVar2 = FUN_1400d1d60(lVar5 + (ulonglong)(uVar2 & 0x3fffffff) + 1);
        lVar5 = (ulonglong)(uVar2 & 0x3fffffff) + lVar3 + 2;
        cVar4 = *(char *)((ulonglong)(uVar2 & 0x3fffffff) + 2 + lVar3);
        if (cVar4 == '\0') break;
        bVar1 = 1 < param_2;
        param_2 = param_2 - 1;
      } while (bVar1);
    }
    lVar3 = 0;
    if (cVar4 != '\0') {
      lVar3 = lVar5;
    }
  }
  return lVar3;
}

