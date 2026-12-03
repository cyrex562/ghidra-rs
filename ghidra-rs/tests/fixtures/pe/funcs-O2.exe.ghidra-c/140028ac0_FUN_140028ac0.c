
bool FUN_140028ac0(short *param_1)

{
  bool bVar1;
  
  bVar1 = false;
  if ((*param_1 == 0x5a4d) &&
     (*(int *)((longlong)param_1 + (longlong)*(int *)(param_1 + 0x1e)) == 0x4550)) {
    bVar1 = *(short *)((longlong)param_1 + (longlong)*(int *)(param_1 + 0x1e) + 0x18) == 0x20b;
  }
  return bVar1;
}

