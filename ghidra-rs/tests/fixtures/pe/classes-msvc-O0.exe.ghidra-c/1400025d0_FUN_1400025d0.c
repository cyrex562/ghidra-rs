
longlong FUN_1400025d0(longlong param_1,undefined8 param_2)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 uVar3;
  
  plVar2 = (longlong *)(param_1 + 8);
  uVar3 = FUN_1400024d0(param_2);
  FUN_140002430(*plVar2,uVar3);
  FUN_140002560();
  lVar1 = *plVar2;
  *plVar2 = *plVar2 + 4;
  return lVar1;
}

