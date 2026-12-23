
undefined8 FUN_1400207e0(longlong param_1,int param_2,longlong *param_3,longlong param_4)

{
  longlong *plVar1;
  undefined8 *puVar2;
  longlong lVar3;
  bool bVar4;
  
  plVar1 = *(longlong **)(param_1 + 8);
  if (param_2 == 0x24) {
    lVar3 = *param_3;
    if ((lVar3 < *plVar1) && (bVar4 = lVar3 < 0, lVar3 = *plVar1, bVar4)) {
      lVar3 = plVar1[2];
    }
    plVar1[2] = lVar3;
    *param_3 = lVar3;
  }
  else {
    if (param_2 != 0xc) {
      return 0xc;
    }
    puVar2 = FUN_140005e30((undefined1 (*) [16])"memdb(%p,%lld)",(double)plVar1[3],
                           (longlong *)*plVar1,param_4);
    *param_3 = (longlong)puVar2;
  }
  return 0;
}

