
undefined4 FUN_140004d70(longlong *param_1)

{
  int iVar1;
  undefined4 local_14;
  
  if (*(int *)((longlong)param_1 + 0xc) < 1) {
    local_14 = 0;
  }
  else {
    iVar1 = *(int *)((longlong)param_1 + 0xc) + -1;
    *(int *)((longlong)param_1 + 0xc) = iVar1;
    local_14 = *(undefined4 *)(*param_1 + (longlong)iVar1 * 4);
  }
  return local_14;
}

