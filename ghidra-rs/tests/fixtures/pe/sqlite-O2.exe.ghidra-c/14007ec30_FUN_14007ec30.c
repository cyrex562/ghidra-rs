
void FUN_14007ec30(longlong *param_1,uint param_2)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar1 = param_1;
  }
  if (((*(uint *)((longlong)plVar1 + 0x74) >> (param_2 & 0x1f) & 1) == 0) &&
     (*(uint *)((longlong)plVar1 + 0x74) =
           *(uint *)((longlong)plVar1 + 0x74) | 1 << ((byte)param_2 & 0x1f), param_2 == 1)) {
    FUN_140020ab0(plVar1);
    return;
  }
  return;
}

