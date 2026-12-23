
undefined8 FUN_14008a060(undefined8 param_1,longlong param_2)

{
  longlong lVar1;
  longlong *plVar2;
  longlong lVar3;
  
  if ((*(byte *)(param_2 + 7) & 1) != 0) {
    lVar1 = *(longlong *)(param_2 + 0x40);
    plVar2 = *(longlong **)(lVar1 + 0x38);
    if (plVar2 != (longlong *)0x0) {
      lVar3 = *(longlong *)(lVar1 + 0x40);
      *plVar2 = lVar3;
      if (lVar3 != 0) {
        *(longlong **)(lVar3 + 0x38) = plVar2;
      }
      *(undefined8 *)(lVar1 + 0x38) = 0;
    }
  }
  return 0;
}

