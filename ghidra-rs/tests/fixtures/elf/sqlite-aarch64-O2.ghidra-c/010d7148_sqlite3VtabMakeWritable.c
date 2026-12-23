
void sqlite3VtabMakeWritable(long *param_1,long param_2)

{
  uint uVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  long *plVar5;
  
  if ((long *)param_1[0x14] != (long *)0x0) {
    param_1 = (long *)param_1[0x14];
  }
  uVar1 = *(uint *)(param_1 + 0x22);
  uVar4 = (ulong)uVar1;
  if (0 < (int)uVar1) {
    plVar5 = (long *)param_1[0x2d];
    do {
      if (param_2 == *plVar5) {
        return;
      }
      uVar4 = uVar4 - 1;
      plVar5 = plVar5 + 1;
    } while (uVar4 != 0);
  }
  lVar3 = sqlite3Realloc((long *)param_1[0x2d],(long)(int)(uVar1 * 8 + 8));
  if (lVar3 == 0) {
    lVar3 = *param_1;
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xdc)) {
        *(undefined4 *)(lVar3 + 400) = 1;
      }
      *(undefined2 *)(lVar3 + 0x19c) = 0;
      *(int *)(lVar3 + 0x198) = *(int *)(lVar3 + 0x198) + 1;
      if (*(long *)(lVar3 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar3 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    lVar2 = param_1[0x22];
    param_1[0x2d] = lVar3;
    *(long *)(lVar3 + (long)(int)lVar2 * 8) = param_2;
    *(int *)(param_1 + 0x22) = (int)lVar2 + 1;
  }
  return;
}

