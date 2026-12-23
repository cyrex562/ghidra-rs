
undefined8 resolveRemoveWindowsCb(undefined8 param_1,long param_2)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  
  if ((*(byte *)(param_2 + 7) & 1) != 0) {
    lVar1 = *(long *)(param_2 + 0x40);
    plVar2 = *(long **)(lVar1 + 0x38);
    if (plVar2 != (long *)0x0) {
      lVar3 = *(long *)(lVar1 + 0x40);
      *plVar2 = lVar3;
      if (lVar3 != 0) {
        *(long **)(lVar3 + 0x38) = plVar2;
      }
      *(undefined8 *)(lVar1 + 0x38) = 0;
    }
  }
  return 0;
}

