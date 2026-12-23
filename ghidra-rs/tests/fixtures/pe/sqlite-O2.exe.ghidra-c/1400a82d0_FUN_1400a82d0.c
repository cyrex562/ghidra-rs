
undefined8 FUN_1400a82d0(longlong param_1,char *param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined8 uVar3;
  ulonglong uVar4;
  
  uVar3 = 0;
  if ((*param_2 == -0x5a) && (*(int *)(param_2 + 0x2c) == (int)(*(longlong **)(param_1 + 0x28))[1]))
  {
    lVar1 = **(longlong **)(param_1 + 0x28);
    uVar2 = (ulonglong)*(ushort *)(lVar1 + 0x60);
    if (uVar2 != 0) {
      uVar4 = 0;
      do {
        if (*(short *)(param_2 + 0x30) == *(short *)(*(longlong *)(lVar1 + 8) + uVar4 * 2)) {
          if (-1 < (short)uVar4) {
            return 0;
          }
          break;
        }
        uVar4 = uVar4 + 1;
      } while (uVar2 != uVar4);
    }
    *(undefined2 *)(param_1 + 0x24) = 1;
    uVar3 = 2;
  }
  return uVar3;
}

