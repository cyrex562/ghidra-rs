
void FUN_140097aa0(undefined8 param_1,int *param_2)

{
  int iVar1;
  longlong *plVar2;
  int iVar3;
  undefined8 local_70;
  code *local_68;
  code *local_60;
  code *local_58;
  undefined4 local_50;
  undefined8 local_48;
  
  if (param_2 != (int *)0x0) {
    iVar1 = *param_2;
    if (0 < iVar1) {
      plVar2 = (longlong *)(param_2 + 2);
      iVar3 = 0;
      do {
        local_68 = FUN_1400afc60;
        local_60 = FUN_140099b80;
        local_58 = FUN_140099b90;
        local_50 = 0;
        local_70 = 0;
        if (*plVar2 != 0) {
          local_48 = param_1;
          FUN_14007c080((longlong)&local_70,*plVar2);
          iVar1 = *param_2;
        }
        iVar3 = iVar3 + 1;
        plVar2 = plVar2 + 4;
      } while (iVar3 < iVar1);
    }
  }
  return;
}

