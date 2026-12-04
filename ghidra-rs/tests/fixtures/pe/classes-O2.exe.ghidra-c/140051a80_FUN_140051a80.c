
longlong FUN_140051a80(longlong param_1,ulonglong param_2,longlong param_3,uint param_4)

{
  char *pcVar1;
  longlong lVar2;
  char *pcVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  
  lVar2 = (longlong)(int)param_4;
  iVar4 = param_4 * 8 + -5;
  do {
    param_4 = param_4 - 1;
    uVar6 = *(uint *)(param_3 + -4 + lVar2 * 4);
    if (uVar6 != 0) {
      uVar5 = (ulonglong)iVar4;
      do {
        uVar5 = uVar5 + 1;
        uVar6 = uVar6 >> 4;
      } while (uVar6 != 0);
      if (uVar5 <= param_2) {
        *(undefined2 *)(param_1 + -2 + uVar5) = 0x29;
        if (lVar2 < 2) {
          pcVar3 = (char *)(param_1 + uVar5 + -2);
        }
        else {
          uVar7 = 0;
          pcVar1 = (char *)(param_1 + uVar5 + -3);
          do {
            pcVar3 = pcVar1;
            uVar6 = *(uint *)(param_3 + uVar7 * 4);
            *pcVar3 = "0123456789abcdef"[uVar6 & 0xf];
            pcVar3[-1] = "0123456789abcdef"[uVar6 >> 4 & 0xf];
            pcVar3[-2] = "0123456789abcdef"[uVar6 >> 8 & 0xf];
            pcVar3[-3] = "0123456789abcdef"[uVar6 >> 0xc & 0xf];
            pcVar3[-4] = "0123456789abcdef"[uVar6 >> 0x10 & 0xf];
            pcVar3[-5] = "0123456789abcdef"[uVar6 >> 0x14 & 0xf];
            pcVar3[-6] = "0123456789abcdef"[uVar6 >> 0x18 & 0xf];
            pcVar3[-7] = "0123456789abcdef"[uVar6 >> 0x1c];
            uVar7 = uVar7 + 1;
            pcVar1 = pcVar3 + -8;
          } while (param_4 != uVar7);
          pcVar3 = pcVar3 + -7;
        }
        param_1 = param_1 + uVar5 + -1;
        uVar6 = *(uint *)(param_3 + -4 + lVar2 * 4);
        pcVar3 = pcVar3 + -1;
        do {
          *pcVar3 = "0123456789abcdef"[uVar6 & 0xf];
          uVar6 = uVar6 >> 4;
          pcVar3 = pcVar3 + -1;
        } while (uVar6 != 0);
        *pcVar3 = '(';
      }
      return param_1;
    }
    lVar2 = lVar2 + -1;
    iVar4 = iVar4 + -8;
  } while (lVar2 != 0);
  return param_1;
}

