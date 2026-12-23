
bool FUN_14001c5d0(byte *param_1,char param_2)

{
  uint uVar1;
  ulonglong uVar2;
  char cVar3;
  char cVar4;
  longlong lVar5;
  uint uVar6;
  uint local_48;
  char local_41;
  
  if ((byte)(*param_1 - 0x3a) < 0xf6) {
    local_41 = param_2;
    uVar1 = FUN_1400d1d60((longlong)param_1);
    uVar1 = uVar1 & 0x3fffffff;
    uVar2 = 0;
    do {
      if (uVar1 == (byte)(&DAT_1401067f1)[uVar2]) {
        if (uVar1 != 0) {
          lVar5 = 0;
          uVar6 = uVar1 + 1;
          do {
            if ((ulonglong)
                (byte)"onoffalseyestruextrafull"[(ulonglong)(byte)(&DAT_1401067e9)[uVar2] + lVar5]
                == 0) {
              cVar3 = (&DAT_1400fd2b0)[param_1[lVar5]];
              cVar4 = '\0';
LAB_14001c6af:
              if (cVar4 != cVar3) goto LAB_14001c63f;
              break;
            }
            cVar4 = (&DAT_1400fd2b0)
                    [(byte)"onoffalseyestruextrafull"
                           [(ulonglong)(byte)(&DAT_1401067e9)[uVar2] + lVar5]];
            cVar3 = (&DAT_1400fd2b0)[param_1[lVar5]];
            if (cVar4 != cVar3) goto LAB_14001c6af;
            uVar6 = uVar6 - 1;
            lVar5 = lVar5 + 1;
          } while (1 < uVar6);
        }
        if ((uVar2 | 0xfffffff8) < 0xfffffffe) {
          local_41 = (&DAT_1401067f9)[uVar2];
          break;
        }
      }
LAB_14001c63f:
      uVar2 = uVar2 + 1;
    } while (uVar2 != 8);
  }
  else {
    local_48 = 0;
    FUN_14004f7b0(param_1,&local_48);
    local_41 = (char)local_48;
  }
  return local_41 != '\0';
}

