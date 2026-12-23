
undefined8 memdbFileControl(long param_1,int param_2,long *param_3)

{
  bool bVar1;
  long lVar2;
  long *plVar3;
  
  plVar3 = *(long **)(param_1 + 8);
  if (param_2 == 0x24) {
    lVar2 = *param_3;
    if ((lVar2 < *plVar3) && (bVar1 = lVar2 < 0, lVar2 = *plVar3, bVar1)) {
      lVar2 = plVar3[2];
    }
    plVar3[2] = lVar2;
    *param_3 = lVar2;
    return 0;
  }
  if (param_2 == 0xc) {
    lVar2 = sqlite3_mprintf("memdb(%p,%lld)",plVar3[3],*plVar3);
    *param_3 = lVar2;
    return 0;
  }
  return 0xc;
}

