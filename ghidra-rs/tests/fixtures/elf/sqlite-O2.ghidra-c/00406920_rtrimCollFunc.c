
int rtrimCollFunc(undefined8 param_1,int param_2,void *param_3,int param_4,void *param_5)

{
  int iVar1;
  int iVar2;
  long lVar3;
  size_t __n;
  size_t sVar4;
  
  sVar4 = (size_t)param_4;
  if (param_2 == 0) {
    iVar1 = 0;
    if (param_4 == 0) {
      return 0;
    }
  }
  else {
    lVar3 = (long)param_2;
    do {
      if (*(char *)((long)param_3 + lVar3 + -1) != ' ') {
        iVar1 = (int)lVar3;
        if (param_4 != 0) goto LAB_00406957;
        goto LAB_00406976;
      }
      lVar3 = lVar3 + -1;
    } while ((int)lVar3 != 0);
    iVar1 = 0;
    if (param_4 == 0) goto LAB_0040698e;
  }
LAB_00406957:
  lVar3 = (long)param_4;
  do {
    if (*(char *)((long)param_5 + lVar3 + -1) != ' ') {
      sVar4 = (size_t)(int)lVar3;
      break;
    }
    lVar3 = lVar3 + -1;
    sVar4 = (size_t)(int)lVar3;
  } while ((int)lVar3 != 0);
LAB_00406976:
  __n = (long)iVar1;
  if ((int)sVar4 <= iVar1) {
    __n = sVar4;
  }
  iVar2 = memcmp(param_3,param_5,__n);
  if (iVar2 != 0) {
    return iVar2;
  }
LAB_0040698e:
  return iVar1 - (int)sVar4;
}

