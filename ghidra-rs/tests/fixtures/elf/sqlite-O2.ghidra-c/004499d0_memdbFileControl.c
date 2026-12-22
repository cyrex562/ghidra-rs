
undefined8 memdbFileControl(long param_1,int param_2,long *param_3)

{
  long *plVar1;
  long lVar2;
  
  plVar1 = *(long **)(param_1 + 8);
  if (param_2 == 0xc) {
    lVar2 = sqlite3_mprintf("memdb(%p,%lld)",plVar1[3],*plVar1);
    *param_3 = lVar2;
    return 0;
  }
  if (param_2 != 0x24) {
    return 0xc;
  }
  lVar2 = *param_3;
  if (lVar2 < *plVar1) {
    if (lVar2 < 0) {
      lVar2 = plVar1[2];
    }
    else {
      lVar2 = *plVar1;
    }
  }
  plVar1[2] = lVar2;
  *param_3 = lVar2;
  return 0;
}

