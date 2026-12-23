
undefined8 exprIdxCover(long param_1,char *param_2)

{
  ulong uVar1;
  long lVar2;
  ulong uVar3;
  
  if ((*param_2 != -0x5a) || (*(int *)(param_2 + 0x2c) != (int)(*(long **)(param_1 + 0x28))[1])) {
    return 0;
  }
  lVar2 = **(long **)(param_1 + 0x28);
  uVar1 = (ulong)*(ushort *)(lVar2 + 0x60);
  if (uVar1 != 0) {
    uVar3 = 0;
    do {
      if (*(short *)(param_2 + 0x30) == *(short *)(*(long *)(lVar2 + 8) + uVar3 * 2)) {
        if (((uint)uVar3 >> 0xf & 1) == 0) {
          return 0;
        }
        break;
      }
      uVar3 = uVar3 + 1;
    } while (uVar1 != uVar3);
  }
  *(undefined2 *)(param_1 + 0x24) = 1;
  return 2;
}

