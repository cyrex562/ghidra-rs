
void backupUpdate(long param_1,uint param_2,undefined8 param_3)

{
  int iVar1;
  
  do {
    if (((*(uint *)(param_1 + 0x30) < 7 &&
          (1 << (ulong)(*(uint *)(param_1 + 0x30) & 0x1f) & 0x61U) != 0) &&
        (param_2 < *(uint *)(param_1 + 0x18))) &&
       (iVar1 = backupOnePage(param_1,param_2,param_3,1), iVar1 != 0)) {
      *(int *)(param_1 + 0x30) = iVar1;
    }
    param_1 = *(long *)(param_1 + 0x40);
  } while (param_1 != 0);
  return;
}

