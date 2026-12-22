
void translateColumnToCopy_isra_0
               (long param_1,long *param_2,int param_3,int param_4,int param_5,undefined4 param_6)

{
  int iVar1;
  undefined4 uVar2;
  int iVar3;
  char *pcVar4;
  char *pcVar5;
  char *pcVar6;
  
  iVar1 = (int)param_2[0x13];
  iVar3 = iVar1 + -1;
  if (-1 < param_3) {
    iVar3 = param_3;
  }
  if (*(char *)(*param_2 + 99) == '\0') {
    pcVar6 = (char *)(param_2[0x12] + (long)iVar3 * 0x18);
  }
  else {
    pcVar6 = &dummy_68;
  }
  if ((*(char *)(param_1 + 99) == '\0') && (param_3 < iVar1)) {
    pcVar4 = pcVar6;
    do {
      while (*(int *)(pcVar4 + 4) == param_4) {
        if (*pcVar4 != '\\') {
          if (*pcVar4 == -0x7b) {
            *pcVar4 = '|';
            *(undefined4 *)(pcVar4 + 4) = param_6;
          }
          break;
        }
        uVar2 = *(undefined4 *)(pcVar4 + 0xc);
        *pcVar4 = 'N';
        pcVar5 = pcVar4 + 0x18;
        pcVar4[0xc] = '\0';
        pcVar4[0xd] = '\0';
        pcVar4[0xe] = '\0';
        pcVar4[0xf] = '\0';
        *(ulong *)(pcVar4 + 4) = CONCAT44(uVar2,*(int *)(pcVar4 + 8) + param_5);
        pcVar4 = pcVar5;
        if (pcVar5 == pcVar6 + (ulong)(uint)(iVar1 - param_3) * 0x18) {
          return;
        }
      }
      pcVar4 = pcVar4 + 0x18;
    } while (pcVar4 != pcVar6 + (ulong)(uint)(iVar1 - param_3) * 0x18);
  }
  return;
}

