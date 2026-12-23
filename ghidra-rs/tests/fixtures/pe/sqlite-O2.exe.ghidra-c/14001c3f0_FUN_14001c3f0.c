
char * FUN_14001c3f0(longlong param_1,char *param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  longlong lVar4;
  char *_Str1;
  char *pcVar5;
  
  if ((param_1 != 0) && (param_2 != (char *)0x0)) {
    do {
      do {
        lVar4 = param_1;
        param_1 = lVar4 + -1;
      } while (*(char *)(lVar4 + -1) != '\0');
    } while (((*(char *)(lVar4 + -2) != '\0') || (*(char *)(lVar4 + -3) != '\0')) ||
            (*(char *)(lVar4 + -4) != '\0'));
    uVar1 = FUN_1400d1d60(lVar4);
    if (*(char *)(lVar4 + 1 + (ulonglong)(uVar1 & 0x3fffffff)) != '\0') {
      pcVar5 = (char *)(lVar4 + (ulonglong)(uVar1 & 0x3fffffff));
      do {
        _Str1 = pcVar5 + 1;
        iVar2 = strcmp(_Str1,param_2);
        uVar1 = FUN_1400d1d60((longlong)_Str1);
        pcVar5 = _Str1 + (ulonglong)(uVar1 & 0x3fffffff) + 1;
        if (iVar2 == 0) {
          return pcVar5;
        }
        uVar3 = FUN_1400d1d60((longlong)pcVar5);
        pcVar5 = pcVar5 + (uVar3 & 0x3fffffff);
      } while (_Str1[(ulonglong)(uVar3 & 0x3fffffff) + (ulonglong)(uVar1 & 0x3fffffff) + 2] != '\0')
      ;
    }
  }
  return (char *)0x0;
}

