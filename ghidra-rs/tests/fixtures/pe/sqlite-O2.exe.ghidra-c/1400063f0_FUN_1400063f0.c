
int FUN_1400063f0(longlong param_1,longlong param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  longlong lVar3;
  
  if (param_1 == 0) {
    return -(uint)(param_2 != 0);
  }
  if (param_2 == 0) {
    return 1;
  }
  if (0 < param_3) {
    uVar2 = param_3 + 1;
    lVar3 = 0;
    do {
      if ((ulonglong)*(byte *)(param_1 + lVar3) == 0) {
        uVar1 = 0;
LAB_14000645e:
        return uVar1 - (byte)(&DAT_1400fd2b0)[*(byte *)(param_2 + lVar3)];
      }
      uVar1 = (uint)(byte)(&DAT_1400fd2b0)[*(byte *)(param_1 + lVar3)];
      if ((&DAT_1400fd2b0)[*(byte *)(param_1 + lVar3)] !=
          (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar3)]) goto LAB_14000645e;
      uVar2 = uVar2 - 1;
      lVar3 = lVar3 + 1;
    } while (1 < uVar2);
  }
  return 0;
}

