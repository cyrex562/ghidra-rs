
ulonglong FUN_140004dd0(longlong *param_1,undefined4 param_2)

{
  int iVar1;
  ulonglong uVar2;
  
  if (*(int *)((longlong)param_1 + 0xc) == (int)param_1[1]) {
    uVar2 = (ulonglong)param_1 & 0xffffffffffffff00;
  }
  else {
    *(undefined4 *)(*param_1 + (longlong)*(int *)((longlong)param_1 + 0xc) * 4) = param_2;
    iVar1 = *(int *)((longlong)param_1 + 0xc) + 1;
    *(int *)((longlong)param_1 + 0xc) = iVar1;
    uVar2 = CONCAT71((uint7)(uint3)((uint)iVar1 >> 8),1);
  }
  return uVar2;
}

