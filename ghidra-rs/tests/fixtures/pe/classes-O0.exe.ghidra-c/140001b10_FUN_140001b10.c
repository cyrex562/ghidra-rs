
int FUN_140001b10(int param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  longlong *plVar5;
  longlong lVar6;
  longlong *local_50;
  
  plVar5 = (longlong *)FUN_140007640(0x28,param_2,param_3,param_4);
  FUN_140002e40(plVar5,"gadget",param_1);
  local_50 = (longlong *)0x0;
  if (plVar5 != (longlong *)0x0) {
    local_50 = plVar5 + 2;
  }
  iVar1 = (**(code **)(*local_50 + 0x10))(local_50,2);
  iVar2 = (**(code **)(*local_50 + 0x10))(local_50,3);
  lVar6 = (**(code **)(*plVar5 + 0x10))();
  iVar3 = FUN_140011c10(lVar6);
  iVar4 = FUN_140002ed0((longlong)plVar5);
  if (local_50 != (longlong *)0x0) {
    (**(code **)(*local_50 + 8))();
  }
  return iVar1 + iVar2 + iVar3 + iVar4;
}

