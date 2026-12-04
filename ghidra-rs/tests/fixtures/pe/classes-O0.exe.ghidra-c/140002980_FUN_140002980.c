
undefined8 FUN_140002980(ulonglong *param_1,undefined4 param_2)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  bool bVar4;
  
  uVar1 = *(uint *)((longlong)param_1 + 0xc);
  uVar3 = (ulonglong)uVar1;
  bVar4 = uVar1 != (uint)param_1[1];
  if (bVar4) {
    uVar3 = *param_1;
    iVar2 = *(int *)((longlong)param_1 + 0xc);
    *(int *)((longlong)param_1 + 0xc) = iVar2 + 1;
    *(undefined4 *)(uVar3 + (longlong)iVar2 * 4) = param_2;
  }
  return CONCAT71((int7)(uVar3 >> 8),bVar4);
}

