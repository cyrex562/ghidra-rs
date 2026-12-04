
void FUN_140011590(undefined8 *param_1,undefined8 *param_2,undefined *param_3,undefined8 param_4)

{
  int iVar1;
  undefined8 uVar2;
  longlong local_6d8 [204];
  undefined1 local_78 [24];
  code *local_60;
  
  FUN_1400393a0(local_6d8,param_1);
  iVar1 = FUN_140039710(local_6d8);
  if (0 < iVar1) {
    do {
      uVar2 = FUN_140039750(local_6d8,(longlong)local_78);
      if ((int)uVar2 != 0) {
        return;
      }
      iVar1 = (*(code *)param_3)(1,10,*param_2,param_2,local_6d8,param_4);
      if (iVar1 != 0) {
        return;
      }
      if (local_60 != (code *)0x0) {
        iVar1 = (*local_60)(1,10,*param_2,param_2,local_6d8);
        if (iVar1 == 7) {
          FUN_1400397a0(local_6d8);
        }
        else if (iVar1 != 8) {
          if (iVar1 != 5) {
            return;
          }
          break;
        }
      }
      iVar1 = FUN_140039710(local_6d8);
    } while (0 < iVar1);
  }
  (*(code *)param_3)(1,0x1a,*param_2,param_2,local_6d8,param_4);
  return;
}

