
void nullifFunc(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  
  iVar1 = sqlite3MemCompare(*param_3,param_3[1],
                            *(undefined8 *)
                             (*(long *)(param_1[3] + 0x90) +
                              ((long)*(int *)(param_1 + 4) * 3 + -3) * 8 + 0x10));
  if (iVar1 == 0) {
    return;
  }
  sqlite3VdbeMemCopy(*param_1,*param_3);
  return;
}

