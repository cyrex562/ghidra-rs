
void backupUpdate(long param_1,uint param_2,undefined8 param_3)

{
  int iVar1;
  
  do {
    if ((((*(int *)(param_1 + 0x30) - 5U < 2) || (*(int *)(param_1 + 0x30) == 0)) &&
        (param_2 < *(uint *)(param_1 + 0x18))) &&
       (iVar1 = backupOnePage(param_1,param_2,param_3,1), iVar1 != 0)) {
      *(int *)(param_1 + 0x30) = iVar1;
      param_1 = *(long *)(param_1 + 0x40);
    }
    else {
      param_1 = *(long *)(param_1 + 0x40);
    }
  } while (param_1 != 0);
  return;
}

