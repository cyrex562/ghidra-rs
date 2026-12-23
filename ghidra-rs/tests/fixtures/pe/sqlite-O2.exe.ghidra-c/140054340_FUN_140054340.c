
undefined8 FUN_140054340(longlong param_1,int *param_2)

{
  int iVar1;
  longlong lVar2;
  char *pcVar3;
  longlong lVar4;
  int iVar5;
  bool bVar6;
  int local_10 [2];
  
  param_2[0x10] = 0;
  param_2[0x11] = 0x3ff00000;
  if (*(char *)(param_1 + 0x28) != '\0') {
    local_10[0] = 0;
    local_10[1] = 0;
    iVar1 = *param_2;
    if (0 < iVar1) {
      pcVar3 = (char *)(*(longlong *)(param_2 + 2) + 5);
      iVar5 = 1;
      do {
        if (((*pcVar3 != '\0') && (pcVar3[-1] == '\x02')) &&
           ((int)(uint)*(byte *)(param_1 + 0x29) <= *(int *)(pcVar3 + -5))) {
          local_10[*(int *)(pcVar3 + -5) - (uint)*(byte *)(param_1 + 0x29)] = iVar5;
        }
        pcVar3 = pcVar3 + 0xc;
        bVar6 = iVar5 != iVar1;
        iVar5 = iVar5 + 1;
      } while (bVar6);
      lVar4 = (longlong)local_10[0];
      if (lVar4 != 0) {
        lVar2 = *(longlong *)(param_2 + 8);
        *(undefined4 *)(lVar2 + -8 + lVar4 * 8) = 1;
        *(undefined1 *)(lVar2 + -4 + lVar4 * 8) = 1;
        lVar4 = (longlong)local_10[1];
        if (lVar4 == 0) {
          return 0;
        }
        param_2[0x10] = 0;
        param_2[0x11] = 0x40340000;
        param_2[0x12] = 0x14;
        param_2[0x13] = 0;
        *(undefined4 *)(lVar2 + -8 + lVar4 * 8) = 2;
        *(undefined1 *)(lVar2 + -4 + lVar4 * 8) = 1;
        return 0;
      }
    }
    param_2[0x10] = -0x400000;
    param_2[0x11] = 0x41dfffff;
    param_2[0x12] = 0x7fffffff;
    param_2[0x13] = 0;
  }
  return 0;
}

