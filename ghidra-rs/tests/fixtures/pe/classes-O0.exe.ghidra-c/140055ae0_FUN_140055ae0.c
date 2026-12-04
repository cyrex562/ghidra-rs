
undefined8 FUN_140055ae0(longlong param_1,uint param_2)

{
  int *piVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  
  iVar4 = *(int *)(param_1 + 0x14);
  iVar3 = (int)param_2 >> 5;
  if (iVar3 <= iVar4) {
    if ((iVar3 < iVar4) && ((param_2 & 0x1f) != 0)) {
      iVar4 = iVar3;
      if ((*(uint *)(param_1 + 0x18 + (longlong)iVar3 * 4) & ~(-1 << (sbyte)(param_2 & 0x1f))) != 0)
      {
        return 1;
      }
    }
    else {
      iVar4 = iVar3;
    }
  }
  lVar2 = (longlong)iVar4 * 4 + 0x18;
  do {
    if (lVar2 < 0x19) {
      return 0;
    }
    piVar1 = (int *)(param_1 + -4 + lVar2);
    lVar2 = lVar2 + -4;
  } while (*piVar1 == 0);
  return 1;
}

