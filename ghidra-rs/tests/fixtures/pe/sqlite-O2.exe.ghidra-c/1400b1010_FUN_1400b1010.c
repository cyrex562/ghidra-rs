
void FUN_1400b1010(longlong *param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  
  plVar4 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar4 = param_1;
  }
  iVar1 = (int)plVar4[0x22];
  if (0 < (longlong)iVar1) {
    lVar3 = 0;
    do {
      if (param_2 == *(longlong *)(plVar4[0x2d] + lVar3 * 8)) {
        return;
      }
      lVar3 = lVar3 + 1;
    } while (iVar1 != lVar3);
  }
  lVar3 = FUN_140002de0(plVar4[0x2d],(longlong)(iVar1 * 8 + 8));
  if (lVar3 == 0) {
    lVar3 = *plVar4;
    if ((*(char *)(lVar3 + 99) == '\0') && (*(char *)(lVar3 + 100) == '\0')) {
      *(undefined1 *)(lVar3 + 99) = 1;
      if (0 < *(int *)(lVar3 + 0xe4)) {
        *(undefined4 *)(lVar3 + 0x198) = 1;
      }
      *(int *)(lVar3 + 0x1a0) = *(int *)(lVar3 + 0x1a0) + 1;
      *(undefined2 *)(lVar3 + 0x1a4) = 0;
      if (*(longlong *)(lVar3 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(lVar3 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    plVar4[0x2d] = lVar3;
    lVar2 = plVar4[0x22];
    *(int *)(plVar4 + 0x22) = (int)lVar2 + 1;
    *(longlong *)(lVar3 + (longlong)(int)lVar2 * 8) = param_2;
  }
  return;
}

