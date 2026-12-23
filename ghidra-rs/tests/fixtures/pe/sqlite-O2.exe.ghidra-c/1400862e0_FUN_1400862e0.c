
undefined8 FUN_1400862e0(longlong param_1,char *param_2)

{
  longlong lVar1;
  int *piVar2;
  ushort uVar3;
  longlong lVar4;
  
  if ((*param_2 == -0x58) || (*param_2 == -0x5a)) {
    lVar1 = *(longlong *)(param_1 + 0x28);
    piVar2 = *(int **)(lVar1 + 8);
    if ((piVar2 != (int *)0x0) && (0 < (longlong)*piVar2)) {
      lVar4 = 0;
      do {
        if (*(int *)(param_2 + 0x2c) == *(int *)((longlong)piVar2 + lVar4 + 0x4c)) {
          uVar3 = 1;
          goto LAB_140086366;
        }
        lVar4 = lVar4 + 0x70;
      } while ((longlong)*piVar2 * 0x70 != lVar4);
    }
    uVar3 = 2;
    if (0 < *(longlong *)(lVar1 + 0x10)) {
      lVar4 = 0;
      do {
        if (*(int *)(*(longlong *)(lVar1 + 0x18) + lVar4 * 4) == *(int *)(param_2 + 0x2c)) {
          return 0;
        }
        lVar4 = lVar4 + 1;
      } while (*(longlong *)(lVar1 + 0x10) != lVar4);
    }
LAB_140086366:
    *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | uVar3;
  }
  return 0;
}

