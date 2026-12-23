
int rtrimCollFunc(undefined8 param_1,int param_2,u8 *param_3,int param_4,u8 *param_5)

{
  int iVar1;
  c_int cVar2;
  int iVar3;
  long lVar4;
  int iVar5;
  
  if (param_2 == 0) {
    iVar3 = 0;
  }
  else {
    lVar4 = (long)param_2;
    do {
      if (param_3[lVar4 + -1] != 0x20) break;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
    iVar3 = (int)lVar4;
  }
  if (param_4 == 0) {
    lVar4 = 0;
  }
  else {
    lVar4 = (long)param_4;
    do {
      if (param_5[lVar4 + -1] != 0x20) break;
      lVar4 = lVar4 + -1;
    } while (lVar4 != 0);
  }
  iVar5 = (int)lVar4;
  iVar1 = iVar3;
  if (iVar5 <= iVar3) {
    iVar1 = iVar5;
  }
  cVar2 = memcmp(param_3,param_5,(long)iVar1);
  iVar3 = iVar3 - iVar5;
  if (cVar2 != 0) {
    iVar3 = cVar2;
  }
  return iVar3;
}

