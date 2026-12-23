
undefined1 FUN_1400bff00(byte *param_1,int param_2,undefined1 param_3)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  char cVar4;
  longlong lVar5;
  char cVar6;
  uint local_48;
  undefined1 local_41;
  
  if ((byte)(*param_1 - 0x3a) < 0xf6) {
    local_41 = param_3;
    uVar1 = FUN_1400d1d60((longlong)param_1);
    uVar1 = uVar1 & 0x3fffffff;
    uVar2 = 0;
    do {
      if (uVar1 == (byte)(&DAT_1401067f1)[uVar2]) {
        if (uVar1 != 0) {
          lVar5 = 0;
          uVar3 = uVar1 + 1;
          do {
            if ((ulonglong)
                (byte)"onoffalseyestruextrafull"[(ulonglong)(byte)(&DAT_1401067e9)[uVar2] + lVar5]
                == 0) {
              cVar6 = (&DAT_1400fd2b0)[param_1[lVar5]];
              cVar4 = '\0';
LAB_1400bffcd:
              if (cVar4 != cVar6) goto LAB_1400bff60;
              break;
            }
            cVar4 = (&DAT_1400fd2b0)
                    [(byte)"onoffalseyestruextrafull"
                           [(ulonglong)(byte)(&DAT_1401067e9)[uVar2] + lVar5]];
            cVar6 = (&DAT_1400fd2b0)[param_1[lVar5]];
            if (cVar4 != cVar6) goto LAB_1400bffcd;
            uVar3 = uVar3 - 1;
            lVar5 = lVar5 + 1;
          } while (1 < uVar3);
        }
        if ((param_2 == 0) || ((uVar2 | 0xfffffff8) < 0xfffffffe)) {
          return (&DAT_1401067f9)[uVar2];
        }
      }
LAB_1400bff60:
      uVar2 = uVar2 + 1;
    } while (uVar2 != 8);
  }
  else {
    local_48 = 0;
    FUN_14004f7b0(param_1,&local_48);
    local_41 = (undefined1)local_48;
  }
  return local_41;
}

