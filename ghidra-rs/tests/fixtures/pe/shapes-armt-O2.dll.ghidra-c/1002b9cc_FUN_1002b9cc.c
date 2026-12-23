
bool FUN_1002b9cc(short *param_1)

{
  bool bVar1;
  
  if ((*param_1 == 0x5a4d) && (*(int *)((int)param_1 + *(int *)(param_1 + 0x1e)) == 0x4550)) {
    bVar1 = *(short *)((int)param_1 + *(int *)(param_1 + 0x1e) + 0x18) == 0x10b;
  }
  else {
    bVar1 = false;
  }
  return bVar1;
}

