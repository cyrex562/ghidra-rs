
void lockTable(long *param_1,int param_2,int param_3,char param_4,undefined8 param_5)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  char *pcVar4;
  int *piVar5;
  
  if ((long *)param_1[0x14] != (long *)0x0) {
    param_1 = (long *)param_1[0x14];
  }
  uVar1 = *(uint *)(param_1 + 0x11);
  uVar3 = (ulong)uVar1;
  if (0 < (int)uVar1) {
    pcVar4 = (char *)(param_1[0x12] + 8);
    do {
      if ((*(int *)(pcVar4 + -8) == param_2) && (*(int *)(pcVar4 + -4) == param_3)) {
        *pcVar4 = *pcVar4 != '\0' || param_4 != '\0';
        return;
      }
      uVar3 = uVar3 - 1;
      pcVar4 = pcVar4 + 0x18;
    } while (uVar3 != 0);
  }
  lVar2 = sqlite3DbReallocOrFree(*param_1,param_1[0x12],(long)(int)(uVar1 * 0x18 + 0x18));
  param_1[0x12] = lVar2;
  if (lVar2 == 0) {
    lVar2 = *param_1;
    *(undefined4 *)(param_1 + 0x11) = 0;
    if ((*(char *)(lVar2 + 99) == '\0') && (*(char *)(lVar2 + 100) == '\0')) {
      *(undefined1 *)(lVar2 + 99) = 1;
      if (0 < *(int *)(lVar2 + 0xdc)) {
        *(undefined4 *)(lVar2 + 400) = 1;
      }
      *(undefined2 *)(lVar2 + 0x19c) = 0;
      *(int *)(lVar2 + 0x198) = *(int *)(lVar2 + 0x198) + 1;
      if (*(long *)(lVar2 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar2 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    piVar5 = (int *)(lVar2 + (long)(int)param_1[0x11] * 0x18);
    *(int *)(param_1 + 0x11) = (int)param_1[0x11] + 1;
    *piVar5 = param_2;
    piVar5[1] = param_3;
    *(char *)(piVar5 + 2) = param_4;
    *(undefined8 *)(piVar5 + 4) = param_5;
  }
  return;
}

