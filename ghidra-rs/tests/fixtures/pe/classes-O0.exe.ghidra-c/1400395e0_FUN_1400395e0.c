
undefined8 FUN_1400395e0(longlong *param_1,int param_2,undefined8 param_3)

{
  char cVar1;
  undefined8 uVar2;
  longlong lVar3;
  undefined1 local_68 [32];
  longlong local_48;
  
  cVar1 = (**(code **)(*param_1 + 0x10))();
  uVar2 = 0xffffe672;
  if (cVar1 != '\0') {
    if (param_2 == -1) {
      (**(code **)(*param_1 + 0x48))(param_1,local_68);
      lVar3 = (**(code **)(*param_1 + 0x18))(param_1,0xfffffffe);
      if (local_48 != 0) {
        (**(code **)(*param_1 + 0x20))(param_1,0xfffffffe,local_48 + lVar3);
      }
      (**(code **)(*param_1 + 0x20))(param_1,0xffffffff,param_3);
      (**(code **)(*param_1 + 0x68))(param_1,0);
    }
    else {
      (**(code **)(*param_1 + 0x20))(param_1,param_2,param_3);
    }
    uVar2 = 0;
  }
  return uVar2;
}

