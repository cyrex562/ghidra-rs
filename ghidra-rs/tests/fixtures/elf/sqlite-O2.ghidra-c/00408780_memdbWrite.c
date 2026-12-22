
undefined8 memdbWrite(long param_1,void *param_2,int param_3,long param_4)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  long lVar4;
  
  plVar2 = *(long **)(param_1 + 8);
  if ((*(uint *)((long)plVar2 + 0x2c) & 4) != 0) {
    return 0x30a;
  }
  lVar3 = *plVar2;
  lVar1 = param_3 + param_4;
  if (lVar3 < lVar1) {
    if (plVar2[1] < lVar1) {
      if ((*(uint *)((long)plVar2 + 0x2c) & 2) == 0) {
        return 0xd;
      }
      if (0 < (int)plVar2[5]) {
        return 0xd;
      }
      lVar3 = plVar2[2];
      if (lVar3 < lVar1) {
        return 0xd;
      }
      if (lVar1 * 2 <= lVar3) {
        lVar3 = lVar1 * 2;
      }
      lVar4 = sqlite3Realloc(plVar2[3]);
      if (lVar4 == 0) {
        return 0xc0a;
      }
      plVar2[3] = lVar4;
      plVar2[1] = lVar3;
      lVar3 = *plVar2;
    }
    else {
      lVar4 = plVar2[3];
    }
    if (lVar3 < param_4) {
      memset((void *)(lVar4 + lVar3),0,param_4 - lVar3);
      lVar4 = plVar2[3];
    }
    *plVar2 = lVar1;
  }
  else {
    lVar4 = plVar2[3];
  }
  memcpy((void *)(lVar4 + param_4),param_2,(long)param_3);
  return 0;
}

