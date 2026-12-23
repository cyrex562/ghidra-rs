
undefined8 memdbWrite(long param_1,____const_u8 param_2,int param_3,long param_4)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long *plVar5;
  
  plVar5 = *(long **)(param_1 + 8);
  if ((*(uint *)((long)plVar5 + 0x2c) >> 2 & 1) != 0) {
    return 0x30a;
  }
  lVar4 = *plVar5;
  lVar1 = param_4 + param_3;
  if (lVar4 < lVar1) {
    if (plVar5[1] < lVar1) {
      if ((((*(uint *)((long)plVar5 + 0x2c) >> 1 & 1) == 0) || (0 < (int)plVar5[5])) ||
         (lVar4 = plVar5[2], lVar4 < lVar1)) {
        return 0xd;
      }
      lVar2 = lVar1 * 2;
      if (lVar4 <= lVar1 * 2) {
        lVar2 = lVar4;
      }
      lVar3 = sqlite3Realloc(plVar5[3],lVar2);
      if (lVar3 == 0) {
        return 0xc0a;
      }
      lVar4 = *plVar5;
      plVar5[3] = lVar3;
      plVar5[1] = lVar2;
    }
    if (param_4 - lVar4 != 0 && lVar4 <= param_4) {
      fastMemset((____u8)(plVar5[3] + lVar4),0,param_4 - lVar4);
    }
    *plVar5 = lVar1;
  }
  memcpyFast((____u8)(plVar5[3] + param_4),param_2,(long)param_3);
  return 0;
}

