
undefined8 vdbePmaReadVarint(long *param_1,undefined8 param_2)

{
  char cVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  ulong uVar6;
  ulong uVar7;
  char *local_48;
  char local_40 [16];
  
  lVar4 = param_1[8];
  lVar3 = *param_1;
  if (lVar4 == 0) {
    lVar5 = (long)(int)param_1[7];
    lVar4 = 0;
    if (lVar5 != 0) {
      lVar4 = lVar3 / lVar5;
    }
    lVar3 = lVar3 - lVar4 * lVar5;
    if (lVar3 == 0 || (int)param_1[7] - (int)lVar3 < 9) {
      uVar7 = 0;
      do {
        uVar2 = vdbePmaReadBlob(param_1,1,&local_48);
        if ((int)uVar2 != 0) {
          return uVar2;
        }
        uVar6 = uVar7 & 0xf;
        uVar7 = (ulong)((int)uVar7 + 1);
        cVar1 = *local_48;
        local_40[uVar6] = cVar1;
      } while (cVar1 < '\0');
      sqlite3GetVarint(local_40,param_2);
      return 0;
    }
    lVar4 = param_1[6];
  }
  uVar7 = sqlite3GetVarint(lVar4 + lVar3);
  *param_1 = *param_1 + (uVar7 & 0xff);
  return 0;
}

