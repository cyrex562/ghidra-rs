
bool FUN_140099f10(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  lVar1 = param_1[5];
  lVar2 = *(longlong *)(lVar1 + 0x20);
  if (lVar2 != param_2) {
    *(longlong *)(lVar1 + 0x20) = param_2;
    FUN_14007c190(param_1,param_2);
    *(longlong *)(lVar1 + 0x20) = lVar2;
  }
  return lVar2 != param_2;
}

