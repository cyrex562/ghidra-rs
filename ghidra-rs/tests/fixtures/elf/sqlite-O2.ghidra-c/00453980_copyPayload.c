
int copyPayload(void *param_1,void *param_2,int param_3,int param_4,undefined8 param_5)

{
  int iVar1;
  
  if (param_4 == 0) {
    memcpy(param_2,param_1,(long)param_3);
    return 0;
  }
  iVar1 = sqlite3PagerWrite(param_5);
  if (iVar1 == 0) {
    memcpy(param_1,param_2,(long)param_3);
    return 0;
  }
  return iVar1;
}

