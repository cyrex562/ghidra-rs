
undefined8 exprIdxCover(long param_1,char *param_2)

{
  ushort uVar1;
  long lVar2;
  long lVar3;
  
  if ((*param_2 != -0x5a) || (*(int *)(param_2 + 0x2c) != (int)(*(long **)(param_1 + 0x28))[1])) {
    return 0;
  }
  lVar2 = **(long **)(param_1 + 0x28);
  uVar1 = *(ushort *)(lVar2 + 0x60);
  if (uVar1 != 0) {
    lVar3 = 0;
    do {
      if (*(short *)(param_2 + 0x30) == *(short *)(*(long *)(lVar2 + 8) + lVar3 * 2)) {
        if (-1 < (short)lVar3) {
          return 0;
        }
        break;
      }
      lVar3 = lVar3 + 1;
    } while ((int)lVar3 < (int)(uint)uVar1);
  }
  *(undefined2 *)(param_1 + 0x24) = 1;
  return 2;
}

