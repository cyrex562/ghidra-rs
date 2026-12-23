
undefined8 pragmaVtabBestIndex(long param_1,int *param_2)

{
  long lVar1;
  int iVar2;
  char cVar3;
  char *pcVar4;
  long lVar5;
  int iVar6;
  int local_8 [2];
  
  cVar3 = *(char *)(param_1 + 0x28);
  param_2[0x10] = 0;
  param_2[0x11] = 0x3ff00000;
  if (cVar3 != '\0') {
    iVar2 = *param_2;
    local_8[0] = 0;
    local_8[1] = 0;
    if (0 < iVar2) {
      pcVar4 = (char *)(*(long *)(param_2 + 2) + 5);
      iVar6 = 1;
      do {
        if (((*pcVar4 != '\0') && (pcVar4[-1] == '\x02')) &&
           ((int)(uint)*(byte *)(param_1 + 0x29) <= *(int *)(pcVar4 + -5))) {
          local_8[*(int *)(pcVar4 + -5) - (uint)*(byte *)(param_1 + 0x29)] = iVar6;
        }
        iVar6 = iVar6 + 1;
        pcVar4 = pcVar4 + 0xc;
      } while (iVar6 - iVar2 != 1);
      if (local_8[0] != 0) {
        lVar5 = *(long *)(param_2 + 8);
        lVar1 = lVar5 + (long)local_8[0] * 8;
        *(undefined4 *)(lVar1 + -8) = 1;
        *(undefined1 *)(lVar1 + -4) = 1;
        if (local_8[1] == 0) {
          return 0;
        }
        lVar5 = lVar5 + (long)local_8[1] * 8;
        param_2[0x10] = 0;
        param_2[0x11] = 0x40340000;
        param_2[0x12] = 0x14;
        param_2[0x13] = 0;
        *(undefined4 *)(lVar5 + -8) = 2;
        *(undefined1 *)(lVar5 + -4) = 1;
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

