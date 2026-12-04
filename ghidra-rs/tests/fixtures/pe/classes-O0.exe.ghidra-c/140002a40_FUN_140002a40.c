
undefined4 FUN_140002a40(longlong *param_1)

{
  int iVar1;
  undefined4 local_1c;
  
  if (*(int *)((longlong)param_1 + 0xc) < 1) {
    local_1c = 0;
  }
  else {
    iVar1 = *(int *)((longlong)param_1 + 0xc) + -1;
    *(int *)((longlong)param_1 + 0xc) = iVar1;
    local_1c = *(undefined4 *)(*param_1 + (longlong)iVar1 * 4);
  }
  return local_1c;
}

