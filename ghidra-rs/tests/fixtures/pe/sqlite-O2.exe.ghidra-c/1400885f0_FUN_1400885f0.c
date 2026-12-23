
void FUN_1400885f0(longlong *param_1,uint param_2,longlong *param_3)

{
  longlong lVar1;
  longlong *plVar2;
  longlong lVar3;
  
  if (*param_3 == 0) {
    plVar2 = param_3 + 1;
  }
  else {
    plVar2 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    lVar3 = -0x100000000;
    do {
      lVar3 = lVar3 + 0x100000000;
      lVar1 = *plVar2;
      plVar2 = plVar2 + 4;
    } while (lVar1 != *param_3);
    plVar2 = (longlong *)(*(longlong *)(*param_1 + 0x20) + (lVar3 >> 0x1b));
  }
  FUN_140011020(param_1,param_2,(byte *)param_3[2],*plVar2);
  return;
}

